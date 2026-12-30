//! Canopy CV-06 tests: search_exact.zig equals a brute-force D1 ranking (vector_exact_acc score
//! + rank over every authorised, non-dead segment row and every authorised tail row) on fixtures and
//! on 10^4 seeded random sets (all three metrics, dims 1..1,024, exact ties, -0, denormals, k >= n,
//! k = 0, empty answers, all rows dead, parts not authorised); hint independence (true q8 table,
//! none, a table of random codes with rho_up / dnorm_up recomputed for those codes); poisoned
//! unauthorised parts never read; a seed threshold never changes the merged answer; exact_budget
//! gives complete = false with exact labels; the tripwire drops a table with a planted too-small
//! rho; Lemma C pruning share on a clustered set at D = 1,024; typed refusals. Threads: 2,000 and
//! more seeded queries per metric give the same answer at 1, 2, 4 and 8 threads and by brute force,
//! also with a seed and with a cut budget; tripwire, errors and refused threads.
const std = @import("std");
const rural = @import("rural");
const se = rural.canopy_vector_search_exact;
const ts = rural.canopy_vector_truth_segment;
const q8 = rural.canopy_vector_q8;
const vea = se.exact_acc;
const vl = se.label_rne;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Allocator = std.mem.Allocator;

const seed_base: u64 = 0x5eed_c0de_0606;
const space_id: ts.SpaceId = [_]u8{1} ++ [_]u8{0x5a} ** 32;
const names: se.Names = .{
    .space_id = space_id,
    .definition_id = [_]u8{1} ++ [_]u8{0x11} ** 32,
    .generation = 7,
    .manifest_id = [_]u8{1} ++ [_]u8{0x22} ** 32,
};

// ---------------------------------------------------------------------------------------------
// World: segments (truth bytes, q8 variants, dead words) and tail rows, built in one arena.

const SegData = struct {
    bytes: []u8,
    seg: ts.Segment,
    q8_true: []u8,
    q8_rand: []u8,
    dead: []u64,
};

const World = struct {
    arena: std.heap.ArenaAllocator,
    metric: se.Metric,
    dims: usize,
    segs: []SegData,
    tail: []se.TailRow,
    query: []f32,

    fn deinit(w: *World) void {
        w.arena.deinit();
    }

    fn inputs(w: *World, which: []const Hint) ![]se.SegmentInput {
        const a = w.arena.allocator();
        const out = try a.alloc(se.SegmentInput, w.segs.len);
        for (w.segs, out, 0..) |s, *o, i| {
            const h = which[i % which.len];
            o.* = .{
                .segment = s.seg,
                .dead = s.dead,
                .q8 = switch (h) {
                    .none => null,
                    .true_table => try q8.decode(s.q8_true),
                    .random_codes => try q8.decode(s.q8_rand),
                },
            };
        }
        return out;
    }
};

const Hint = enum { none, true_table, random_codes };

fn metricQ(m: se.Metric) q8.Metric {
    return switch (m) {
        .dot => .dot,
        .cosine => .cosine,
        .squared_l2 => .squared_l2,
    };
}

fn restampDigest(buf: []u8) void {
    const body_len = buf.len - q8.digest_bytes;
    buf[body_len] = q8.alg_sha256;
    Sha256.hash(buf[0..body_len], buf[body_len + 1 ..][0..32], .{});
}

fn writeF32(buf: []u8, off: usize, v: f32) void {
    std.mem.writeInt(u32, buf[off..][0..4], @bitCast(v), .little);
}

/// Recompute rho_up and dnorm_up of row `row` (part exponent e) for the codes now in `buf`, exactly
/// as the builder defines them (q8.zig header: rho_up = RU_f32 sqrt ||x - 2^e t||^2,
/// dnorm_up = RU_f32 ||2^e t||), so Lemma A holds for any codes.
fn restat(buf: []u8, blob: q8.Blob, metric: se.Metric, row: usize, e: i16, o: []const f32, x: []f32, d: []f32) !void {
    if (metric == .cosine) try q8.normalizeRow(o, x) else @memcpy(x, o);
    const codes = blob.rowCodes(row);
    for (d, codes) |*di, t| di.* = @floatCast(@as(f64, @floatFromInt(t)) * q8.pow2(e));
    for (d) |di| if (!std.math.isFinite(di)) return error.CodeOverflow;
    const rho = q8.accSqrtToF32Up(try vea.squaredL2(x, d));
    const dn = q8.accSqrtToF32Up(try vea.squaredNorm(d));
    const off = blob.stats_offset + row * q8.rowStatBytes(metricQ(metric));
    writeF32(buf, off, rho);
    writeF32(buf, off + 4, dn);
}

fn randomCodesTable(a: Allocator, r: std.Random, seg: ts.Segment, metric: se.Metric, true_bytes: []const u8) ![]u8 {
    const buf = try a.dupe(u8, true_bytes);
    const blob = try q8.decode(buf);
    const dims: usize = seg.dims;
    const x = try a.alloc(f32, dims);
    const d = try a.alloc(f32, dims);
    const o = try a.alloc(f32, dims);
    for (0..seg.part_count) |p| {
        const part = seg.partAt(p);
        const e = blob.partExponent(p);
        for (part.first_row..part.first_row + part.row_count) |row| {
            const codes: []u8 = buf[blob.codes_offset + row * dims ..][0..dims];
            // Any codes whose decoded value 2^e t is a finite f32 (large e: smaller codes).
            const lim: i32 = if (e <= 120) 127 else @as(i32, 1) << @intCast(126 - @as(i32, e));
            for (codes) |*c| c.* = @bitCast(@as(i8, @intCast(r.intRangeAtMost(i32, -lim, lim))));
            try restat(buf, blob, metric, row, e, seg.readRowVector(row, o), x, d);
        }
    }
    restampDigest(buf);
    _ = try q8.decode(buf);
    return buf;
}

fn makeSeg(a: Allocator, r: std.Random, metric: se.Metric, dims: usize, rows: []ts.Row) !SegData {
    std.sort.pdq(ts.Row, rows, {}, struct {
        fn lt(_: void, x: ts.Row, y: ts.Row) bool {
            if (x.partition != y.partition) return x.partition < y.partition;
            return std.mem.order(u8, x.id, y.id) == .lt;
        }
    }.lt);
    const input: ts.Input = .{ .space_id = space_id, .dims = @intCast(dims), .rows = rows };
    const bytes = try a.alloc(u8, try ts.encodedLen(input));
    _ = try ts.encode(input, bytes);
    const seg = try ts.decode(bytes);
    const qlen = try q8.encodedLen(metricQ(metric), seg.dims, seg.row_count, seg.part_count);
    const qt = try a.alloc(u8, qlen);
    _ = try q8.buildFromSegment(seg, metricQ(metric), qt);
    const qr = try randomCodesTable(a, r, seg, metric, qt);
    const dead = try a.alloc(u64, (rows.len + 63) / 64);
    @memset(dead, 0);
    return .{ .bytes = bytes, .seg = seg, .q8_true = qt, .q8_rand = qr, .dead = dead };
}

fn randF32(r: std.Random) f32 {
    const sign: u32 = if (r.boolean()) 0x8000_0000 else 0;
    const bits: u32 = switch (r.uintLessThan(u32, 100)) {
        0...9 => 0, // +-0
        10...14 => r.intRangeAtMost(u32, 1, 0x7f_ffff), // denormal
        15...16 => (@as(u32, r.intRangeAtMost(u32, 200, 254)) << 23) | r.uintLessThan(u32, 1 << 23), // huge
        17...40 => @as(u32, @bitCast(@as(f32, @floatFromInt(r.intRangeAtMost(i32, 0, 3))))), // small ints: ties
        else => (@as(u32, r.intRangeAtMost(u32, 117, 137)) << 23) | r.uintLessThan(u32, 1 << 23),
    };
    return @bitCast(bits | sign);
}

fn randVec(r: std.Random, out: []f32, metric: se.Metric) void {
    for (out) |*x| x.* = randF32(r);
    if (metric == .cosine) {
        for (out) |x| if (x != 0) return;
        out[r.uintLessThan(usize, out.len)] = 1.0;
    }
}

fn randDims(r: std.Random) usize {
    return switch (r.uintLessThan(u32, 100)) {
        0...69 => r.intRangeAtMost(usize, 1, 12),
        70...94 => r.intRangeAtMost(usize, 13, 128),
        else => r.intRangeAtMost(usize, 129, 1024),
    };
}

fn randomWorld(r: std.Random, case_no: usize) !World {
    var w: World = .{ .arena = .init(std.testing.allocator), .metric = undefined, .dims = undefined, .segs = &.{}, .tail = &.{}, .query = &.{} };
    errdefer w.deinit();
    const a = w.arena.allocator();
    w.metric = @enumFromInt(r.uintLessThan(u8, 3));
    w.dims = randDims(r);
    const big = w.dims > 128;
    var pool: std.ArrayList([]f32) = .empty;
    const nseg = r.uintLessThan(usize, 4);
    w.segs = try a.alloc(SegData, nseg);
    var id_no: usize = 0;
    for (w.segs) |*sd| {
        var rows: std.ArrayList(ts.Row) = .empty;
        var parts = [_]bool{false} ** 5;
        const np = r.intRangeAtMost(usize, 1, 3);
        for (0..np) |_| parts[r.uintLessThan(usize, 5)] = true;
        for (parts, 0..) |on, p| {
            if (!on) continue;
            const nr = r.intRangeAtMost(usize, 1, if (big) 3 else 6);
            for (0..nr) |_| {
                const v = try a.alloc(f32, w.dims);
                if (pool.items.len > 0 and r.uintLessThan(u32, 5) == 0) {
                    @memcpy(v, pool.items[r.uintLessThan(usize, pool.items.len)]); // equal vectors, other id
                } else randVec(r, v, w.metric);
                try pool.append(a, v);
                const id = try std.fmt.allocPrint(a, "c{d}-r{d:0>3}", .{ case_no % 7, id_no });
                id_no += 1;
                try rows.append(a, .{ .partition = @intCast(p), .id = id, .revision = 1, .vector = v });
            }
        }
        sd.* = try makeSeg(a, r, w.metric, w.dims, rows.items);
        const all_dead = r.uintLessThan(u32, 10) == 0;
        for (0..sd.seg.row_count) |i| {
            if (all_dead or r.uintLessThan(u32, 5) == 0) sd.dead[i / 64] |= @as(u64, 1) << @intCast(i % 64);
        }
    }
    const nt = r.uintLessThan(usize, 4);
    w.tail = try a.alloc(se.TailRow, nt);
    for (w.tail) |*t| {
        const v = try a.alloc(f32, w.dims);
        if (pool.items.len > 0 and r.uintLessThan(u32, 4) == 0) {
            @memcpy(v, pool.items[r.uintLessThan(usize, pool.items.len)]);
        } else randVec(r, v, w.metric);
        t.* = .{ .id = try std.fmt.allocPrint(a, "t{d:0>3}", .{id_no}), .partition = r.uintLessThan(u32, 5), .vector = v };
        id_no += 1;
    }
    w.query = try a.alloc(f32, w.dims);
    if (pool.items.len > 0 and r.uintLessThan(u32, 4) == 0) {
        @memcpy(w.query, pool.items[r.uintLessThan(usize, pool.items.len)]);
    } else randVec(r, w.query, w.metric);
    return w;
}

// ---------------------------------------------------------------------------------------------
// Brute force D1 reference

const Expect = struct { id: []const u8, score: vea.Exact, label: f64, position: vl.Position };

fn rankLess(_: void, x: Expect, y: Expect) bool {
    return vea.rank(x.score, x.id, y.score, y.id) == .lt;
}

fn isAuth(list: []const u32, p: u32) bool {
    return std.mem.indexOfScalar(u32, list, p) != null;
}

/// Every authorised, non-dead segment row and every authorised tail row, scored exactly, in D1
/// order (all of them; callers take the prefix).
fn bruteAll(a: Allocator, metric: se.Metric, q: []const f32, segs: []const se.SegmentInput, authorised: []const u32, tail: []const se.TailRow) ![]Expect {
    var out: std.ArrayList(Expect) = .empty;
    for (segs) |s| {
        const buf = try a.alloc(f32, s.segment.dims);
        for (0..s.segment.part_count) |p| {
            const part = s.segment.partAt(p);
            if (!isAuth(authorised, part.partition)) continue;
            for (part.first_row..part.first_row + part.row_count) |row| {
                if ((s.dead[row / 64] >> @intCast(row % 64)) & 1 == 1) continue;
                const sc = try vea.score(metric, q, s.segment.readRowVector(row, buf));
                const lab = try vl.ofExact(sc);
                try out.append(a, .{ .id = s.segment.rowId(row), .score = sc, .label = lab.value, .position = lab.position });
            }
        }
    }
    for (tail) |t| {
        if (!isAuth(authorised, t.partition)) continue;
        const sc = try vea.score(metric, q, t.vector);
        const lab = try vl.ofExact(sc);
        try out.append(a, .{ .id = t.id, .score = sc, .label = lab.value, .position = lab.position });
    }
    std.sort.pdq(Expect, out.items, {}, rankLess);
    return out.items;
}

const Run = struct { result: se.Result, hits: []se.Hit };

fn allocWork(a: Allocator, sz: se.WorkSizes) !se.Work {
    return .{
        .u_codes = try a.alloc(i16, sz.u_codes),
        .rows4 = try a.alloc(f32, sz.rows4),
        .candidates = try a.alloc(se.Candidate, sz.candidates),
        .scored = try a.alloc(se.Scored, sz.scored),
        .heap = try a.alloc(u32, sz.heap),
        .q8_off = try a.alloc(bool, sz.q8_off),
        .parts = try a.alloc(se.Part, sz.parts),
    };
}

fn runSearch(a: Allocator, input: se.Input, options: se.Options) !Run {
    const sz = (try se.sizes(input)).forOptions(options);
    const work = try allocWork(a, sz);
    const hits = try a.alloc(se.Hit, sz.hits);
    const res = try se.search(input, options, work, hits);
    return .{ .result = res, .hits = hits[0..res.count] };
}

fn expectSameHits(hits: []const se.Hit, want: []const Expect) !void {
    try std.testing.expectEqual(want.len, hits.len);
    for (hits, want) |h, e| {
        try std.testing.expectEqualSlices(u8, e.id, h.id);
        try std.testing.expectEqual(@as(u64, @bitCast(e.label)), @as(u64, @bitCast(h.label)));
        try std.testing.expectEqual(e.position, h.position);
        try std.testing.expect(vea.compareScore(e.score, h.score) == .eq);
    }
}

fn hitsEqual(x: []const se.Hit, y: []const se.Hit) bool {
    if (x.len != y.len) return false;
    for (x, y) |a, b| {
        if (!std.mem.eql(u8, a.id, b.id) or a.ref.segment != b.ref.segment or a.ref.row != b.ref.row) return false;
        if (@as(u64, @bitCast(a.label)) != @as(u64, @bitCast(b.label)) or a.position != b.position) return false;
    }
    return true;
}

fn randAuthorised(a: Allocator, r: std.Random) ![]u32 {
    var list: std.ArrayList(u32) = .empty;
    for (0..5) |p| if (r.uintLessThan(u32, 4) != 0) try list.append(a, @intCast(p));
    return list.items;
}

// ---------------------------------------------------------------------------------------------
// (a) + (b): brute-force equality and hint independence on 10^4 seeded sets

test "seeded: 10^4 random sets equal brute-force D1, with true, absent and random-code q8 tables" {
    var prng = std.Random.DefaultPrng.init(seed_base);
    const r = prng.random();
    var metric_seen = [_]usize{0} ** 3;
    var max_dims_seen: usize = 0;
    var k_ge_n: usize = 0;
    var k_zero: usize = 0;
    var empty: usize = 0;
    var stage_q: usize = 0;
    for (0..10_000) |case_no| {
        var w = try randomWorld(r, case_no);
        defer w.deinit();
        const a = w.arena.allocator();
        metric_seen[@intFromEnum(w.metric)] += 1;
        max_dims_seen = @max(max_dims_seen, w.dims);
        const authorised = try randAuthorised(a, r);
        const segs_true = try w.inputs(&.{.true_table});
        const want_all = try bruteAll(a, w.metric, w.query, segs_true, authorised, w.tail);
        const k = r.uintLessThan(usize, want_all.len + 3);
        if (k == 0) k_zero += 1;
        if (k >= want_all.len) k_ge_n += 1;
        if (want_all.len == 0) empty += 1;
        const want = want_all[0..@min(k, want_all.len)];
        var first: ?[]const se.Hit = null;
        const variants = [_][]const Hint{ &.{.true_table}, &.{.none}, &.{.random_codes}, &.{ .none, .true_table, .random_codes } };
        for (variants) |hv| {
            const input: se.Input = .{
                .names = names,
                .metric = w.metric,
                .query = w.query,
                .k = k,
                .segments = try w.inputs(hv),
                .authorised = authorised,
                .tail = w.tail,
            };
            const run = try runSearch(a, input, .{});
            try std.testing.expect(run.result.complete);
            try std.testing.expectEqual(@as(usize, 0), run.result.derived_corrupt);
            try std.testing.expectEqualSlices(u8, &names.manifest_id, &run.result.names.manifest_id);
            stage_q += run.result.stage_q_rows;
            expectSameHits(run.hits, want) catch |e| {
                std.debug.print("case {d} metric {s} dims {d} k {d} hint {any}\n", .{ case_no, @tagName(w.metric), w.dims, k, hv });
                return e;
            };
            if (first) |f| {
                try std.testing.expect(hitsEqual(f, run.hits)); // byte-identical answers
            } else first = run.hits;
        }
    }
    for (metric_seen) |c| try std.testing.expect(c > 3000);
    try std.testing.expect(max_dims_seen > 1000);
    try std.testing.expect(k_zero > 100 and k_ge_n > 500 and empty > 100 and stage_q > 10_000);
}

// ---------------------------------------------------------------------------------------------
// Fixtures

fn fixtureWorld(metric: se.Metric) !World {
    var w: World = .{ .arena = .init(std.testing.allocator), .metric = metric, .dims = 4, .segs = &.{}, .tail = &.{}, .query = &.{} };
    errdefer w.deinit();
    const a = w.arena.allocator();
    var prng = std.Random.DefaultPrng.init(seed_base + 1);
    const vecs = [_][4]f32{
        .{ 1, 0, 0, 0 }, .{ 1, 0, 0, 0 }, // exact tie, ids decide
        .{ -0.0, 1, 0, 0 },  .{ 0x1p-149, 0, 0, 0 }, // denormal
        .{ 0.5, 0.5, 0, 0 }, .{ 2, -1, 0.25, -0.0 },
        .{ 0, 0, 3, 0 },     .{ 1, 1, 1, 1 },
    };
    const parts = [_]u32{ 0, 0, 1, 1, 2, 2, 3, 3 };
    var rows: [8]ts.Row = undefined;
    for (&rows, vecs, parts, 0..) |*row, v, p, i| {
        row.* = .{ .partition = p, .id = try std.fmt.allocPrint(a, "row-{d}", .{i}), .revision = 1, .vector = try a.dupe(f32, &v) };
    }
    w.segs = try a.alloc(SegData, 1);
    w.segs[0] = try makeSeg(a, prng.random(), metric, 4, &rows);
    w.tail = try a.alloc(se.TailRow, 2);
    w.tail[0] = .{ .id = "tail-a", .partition = 1, .vector = try a.dupe(f32, &[_]f32{ 1, 0, 0, 0 }) };
    w.tail[1] = .{ .id = "tail-b", .partition = 9, .vector = try a.dupe(f32, &[_]f32{ 9, 9, 9, 9 }) };
    w.query = try a.dupe(f32, &[_]f32{ 1, 0.25, -0.0, 0x1p-140 });
    return w;
}

test "fixtures: every metric, every k, ties by id, tail, unauthorised parts, dead rows" {
    for ([_]se.Metric{ .dot, .cosine, .squared_l2 }) |metric| {
        var w = try fixtureWorld(metric);
        defer w.deinit();
        const a = w.arena.allocator();
        // Row 1 dead (its tie partner row 0 stays), partition 3 not authorised.
        w.segs[0].dead[0] = 0b10;
        const authorised = [_]u32{ 0, 1, 2, 9 };
        for ([_]Hint{ .true_table, .none, .random_codes }) |h| {
            const segs = try w.inputs(&.{h});
            const want_all = try bruteAll(a, metric, w.query, segs, &authorised, w.tail);
            try std.testing.expectEqual(@as(usize, 7), want_all.len); // 5 segment rows + 2 tail rows
            for (0..want_all.len + 2) |k| {
                const run = try runSearch(a, .{ .names = names, .metric = metric, .query = w.query, .k = k, .segments = segs, .authorised = &authorised, .tail = w.tail }, .{});
                try std.testing.expect(run.result.complete);
                try expectSameHits(run.hits, want_all[0..@min(k, want_all.len)]);
            }
        }
        // Exact tie: with row 1 alive, row-0 ranks before row-1 (lesser id) wherever they meet.
        w.segs[0].dead[0] = 0;
        const segs = try w.inputs(&.{.true_table});
        const run = try runSearch(a, .{ .names = names, .metric = metric, .query = w.query, .k = 10, .segments = segs, .authorised = &.{0}, .tail = &.{} }, .{});
        try std.testing.expectEqual(@as(usize, 2), run.hits.len);
        try std.testing.expectEqualStrings("row-0", run.hits[0].id);
        try std.testing.expectEqualStrings("row-1", run.hits[1].id);
        try std.testing.expectEqual(@as(u64, @bitCast(run.hits[0].label)), @as(u64, @bitCast(run.hits[1].label)));
        // All rows dead and no tail: empty, complete.
        @memset(w.segs[0].dead, 0);
        w.segs[0].dead[0] = 0xff;
        const none = try runSearch(a, .{ .names = names, .metric = metric, .query = w.query, .k = 3, .segments = try w.inputs(&.{.true_table}), .authorised = &.{ 0, 1, 2, 3 } }, .{});
        try std.testing.expectEqual(@as(usize, 0), none.hits.len);
        try std.testing.expect(none.result.complete);
    }
}

// ---------------------------------------------------------------------------------------------
// (b) a table naming another truth digest is not used; the answer is unchanged

test "hint independence: q8 table of another segment (other truth digest) is ignored" {
    var prng = std.Random.DefaultPrng.init(seed_base + 2);
    const r = prng.random();
    var done: usize = 0;
    var case_no: usize = 0;
    while (done < 200) : (case_no += 1) {
        var w = try randomWorld(r, case_no);
        defer w.deinit();
        if (w.segs.len < 2) continue;
        const a = w.arena.allocator();
        const segs = try w.inputs(&.{.true_table});
        const swapped = try a.dupe(se.SegmentInput, segs);
        swapped[0].q8 = segs[1].q8;
        const authorised = [_]u32{ 0, 1, 2, 3, 4 };
        const want = try bruteAll(a, w.metric, w.query, segs, &authorised, w.tail);
        if (want.len == 0) continue;
        const k = r.intRangeAtMost(usize, 1, want.len + 1);
        const run = try runSearch(a, .{ .names = names, .metric = w.metric, .query = w.query, .k = k, .segments = swapped, .authorised = &authorised, .tail = w.tail }, .{});
        try std.testing.expect(run.result.complete);
        try std.testing.expect(run.result.derived_ignored >= 1);
        try expectSameHits(run.hits, want[0..@min(k, want.len)]);
        done += 1;
    }
}

// ---------------------------------------------------------------------------------------------
// (c) a planted unauthorised part is never read

test "poisoned unauthorised parts and tail rows are never read" {
    var prng = std.Random.DefaultPrng.init(seed_base + 3);
    const r = prng.random();
    for (0..300) |case_no| {
        var w = try randomWorld(r, case_no);
        defer w.deinit();
        const a = w.arena.allocator();
        const authorised = [_]u32{ 0, 2, 4 };
        const segs = try w.inputs(&.{ .true_table, .random_codes, .none });
        const want = try bruteAll(a, w.metric, w.query, segs, &authorised, w.tail);
        const k = r.uintLessThan(usize, want.len + 2);
        // Poison partitions 1 and 3: NaN vector bytes, invalid id bytes, invalid codes and NaN stats.
        for (w.segs, segs) |*sd, s| {
            const dims: usize = sd.seg.dims;
            for (0..sd.seg.part_count) |p| {
                const part = sd.seg.partAt(p);
                if (part.partition != 1 and part.partition != 3) continue;
                for (part.first_row..part.first_row + part.row_count) |row| {
                    const vb = sd.seg.rowVectorBytes(row);
                    const off = @intFromPtr(vb.ptr) - @intFromPtr(sd.bytes.ptr);
                    @memset(sd.bytes[off..][0..vb.len], 0xff);
                    const id = sd.seg.rowId(row);
                    const ioff = @intFromPtr(id.ptr) - @intFromPtr(sd.bytes.ptr);
                    @memset(sd.bytes[ioff..][0..id.len], 0xff);
                    if (s.q8) |b| {
                        const qb: []u8 = @constCast(b.bytes);
                        @memset(qb[b.codes_offset + row * dims ..][0..dims], 0x80);
                        const so = b.stats_offset + row * q8.rowStatBytes(b.metric);
                        @memset(qb[so..][0..q8.rowStatBytes(b.metric)], 0xff);
                    }
                }
            }
        }
        const tail = try a.alloc(se.TailRow, w.tail.len + 1);
        @memcpy(tail[0..w.tail.len], w.tail);
        const nan_vec = try a.alloc(f32, w.dims);
        @memset(nan_vec, std.math.nan(f32));
        tail[w.tail.len] = .{ .id = "\xff\xff", .partition = 3, .vector = nan_vec[0..@max(1, w.dims / 2)] };
        const run = try runSearch(a, .{ .names = names, .metric = w.metric, .query = w.query, .k = k, .segments = segs, .authorised = &authorised, .tail = tail }, .{});
        try std.testing.expect(run.result.complete);
        try expectSameHits(run.hits, want[0..@min(k, want.len)]);
    }
}

// ---------------------------------------------------------------------------------------------
// (d) seed threshold and exact_budget

test "seed: the k-th best of a disjoint exactly scored set never changes the merged answer" {
    var prng = std.Random.DefaultPrng.init(seed_base + 4);
    const r = prng.random();
    var used: usize = 0;
    var fewer: usize = 0;
    for (0..1500) |case_no| {
        var w = try randomWorld(r, case_no);
        defer w.deinit();
        const a = w.arena.allocator();
        const authorised = [_]u32{ 0, 1, 2, 3, 4 };
        const segs = try w.inputs(&.{ .true_table, .none });
        const local = try bruteAll(a, w.metric, w.query, segs, &authorised, w.tail);
        // B: rows scored exactly elsewhere (ids "b..." never collide).
        const nb = r.intRangeAtMost(usize, 1, 6);
        const b = try a.alloc(Expect, nb);
        for (b, 0..) |*e, i| {
            const v = try a.alloc(f32, w.dims);
            if (w.tail.len > 0 and r.boolean()) {
                @memcpy(v, w.tail[0].vector); // a local vector: exact ties across the two sets
            } else randVec(r, v, w.metric);
            const sc = try vea.score(w.metric, w.query, v);
            const lab = try vl.ofExact(sc);
            e.* = .{ .id = try std.fmt.allocPrint(a, "b{d}", .{i}), .score = sc, .label = lab.value, .position = lab.position };
        }
        std.sort.pdq(Expect, b, {}, rankLess);
        const k = r.intRangeAtMost(usize, 1, nb);
        const seed_score = b[k - 1].score;
        const run = try runSearch(a, .{ .names = names, .metric = w.metric, .query = w.query, .k = k, .segments = segs, .authorised = &authorised, .tail = w.tail, .seed = seed_score }, .{});
        try std.testing.expect(run.result.complete);
        if (run.hits.len < @min(k, local.len)) fewer += 1;
        // Merge: hits + top k of B, D1, first k.
        const merged = try a.alloc(Expect, run.hits.len + k);
        for (run.hits, 0..) |h, i| merged[i] = .{ .id = h.id, .score = h.score, .label = h.label, .position = h.position };
        @memcpy(merged[run.hits.len..], b[0..k]);
        std.sort.pdq(Expect, merged, {}, rankLess);
        // Reference: brute force over local + B.
        const all = try a.alloc(Expect, local.len + nb);
        @memcpy(all[0..local.len], local);
        @memcpy(all[local.len..], b);
        std.sort.pdq(Expect, all, {}, rankLess);
        const want = all[0..k];
        for (merged[0..k], want) |m, e| {
            try std.testing.expectEqualSlices(u8, e.id, m.id);
            try std.testing.expectEqual(@as(u64, @bitCast(e.label)), @as(u64, @bitCast(m.label)));
        }
        used += 1;
    }
    try std.testing.expect(used == 1500 and fewer > 100);
}

test "exact_budget below the survivors: complete = false, fast order, every label exact" {
    var prng = std.Random.DefaultPrng.init(seed_base + 5);
    const r = prng.random();
    var cut_cases: usize = 0;
    for (0..1000) |case_no| {
        var w = try randomWorld(r, case_no);
        defer w.deinit();
        const a = w.arena.allocator();
        const authorised = [_]u32{ 0, 1, 2, 3, 4 };
        const segs = try w.inputs(&.{.true_table});
        const want = try bruteAll(a, w.metric, w.query, segs, &authorised, w.tail);
        if (want.len < 3) continue;
        const k = r.intRangeAtMost(usize, 2, want.len);
        const budget = r.uintLessThan(usize, 2);
        const run = try runSearch(a, .{ .names = names, .metric = w.metric, .query = w.query, .k = k, .segments = segs, .authorised = &authorised, .tail = w.tail }, .{ .exact_budget = budget });
        try std.testing.expect(run.result.exact_scored <= budget);
        if (run.result.complete) continue; // everything decided within the budget
        cut_cases += 1;
        try std.testing.expectEqual(k, run.hits.len);
        const buf = try a.alloc(f32, w.dims);
        for (run.hits, 0..) |h, i| {
            const v = if (h.ref.segment == se.tail_segment) w.tail[h.ref.row].vector else segs[h.ref.segment].segment.readRowVector(h.ref.row, buf);
            const sc = try vea.score(w.metric, w.query, v);
            const lab = try vl.ofExact(sc);
            try std.testing.expectEqual(@as(u64, @bitCast(lab.value)), @as(u64, @bitCast(h.label)));
            try std.testing.expectEqual(lab.position, h.position);
            for (run.hits[0..i]) |p| try std.testing.expect(!(p.ref.segment == h.ref.segment and p.ref.row == h.ref.row));
        }
    }
    try std.testing.expect(cut_cases > 300);
}

// ---------------------------------------------------------------------------------------------
// (b2) tripwire: a planted too-small rho on a surviving row

test "tripwire: too-small rho on the best row drops the table, answer unchanged" {
    var prng = std.Random.DefaultPrng.init(seed_base + 6);
    const r = prng.random();
    for ([_]se.Metric{ .dot, .cosine, .squared_l2 }) |metric| {
        var w: World = .{ .arena = .init(std.testing.allocator), .metric = metric, .dims = 64, .segs = &.{}, .tail = &.{}, .query = &.{} };
        defer w.deinit();
        const a = w.arena.allocator();
        var rows: [40]ts.Row = undefined;
        for (&rows, 0..) |*row, i| {
            const v = try a.alloc(f32, 64);
            for (v) |*x| x.* = @floatCast(r.float(f64) * 2.0 - 1.0);
            row.* = .{ .partition = @intCast(i % 2), .id = try std.fmt.allocPrint(a, "r{d:0>2}", .{i}), .revision = 1, .vector = v };
        }
        w.segs = try a.alloc(SegData, 1);
        w.segs[0] = try makeSeg(a, r, metric, 64, &rows);
        w.query = try a.alloc(f32, 64);
        @memcpy(w.query, w.segs[0].seg.readRowVector(5, try a.alloc(f32, 64)));
        for (w.query) |*x| x.* += @floatCast((r.float(f64) - 0.5) * 0.01);
        const segs = try w.inputs(&.{.true_table});
        const authorised = [_]u32{ 0, 1 };
        const want = try bruteAll(a, metric, w.query, segs, &authorised, &.{});
        // Find the best row and set its rho_up to 0 (codes and dnorm_up unchanged).
        var best: usize = 0;
        for (0..w.segs[0].seg.row_count) |row| {
            if (std.mem.eql(u8, w.segs[0].seg.rowId(row), want[0].id)) best = row;
        }
        const blob = try q8.decode(w.segs[0].q8_true);
        writeF32(w.segs[0].q8_true, blob.stats_offset + best * q8.rowStatBytes(blob.metric), 0.0);
        restampDigest(w.segs[0].q8_true);
        const planted = try w.inputs(&.{.true_table});
        const run = try runSearch(a, .{ .names = names, .metric = metric, .query = w.query, .k = 3, .segments = planted, .authorised = &authorised }, .{});
        try std.testing.expect(run.result.complete);
        try std.testing.expectEqual(@as(usize, 1), run.result.derived_corrupt);
        try std.testing.expectEqual(@as(usize, 1), run.result.restarts);
        try std.testing.expectEqual(@as(usize, 0), run.result.stage_q_rows); // rescored without it
        try expectSameHits(run.hits, want[0..3]);
    }
}

// ---------------------------------------------------------------------------------------------
// (e) Lemma C counter on a clustered set at D = 1,024, k = 10

test "Lemma C: pruning on a clustered seeded set at D = 1,024, k = 10" {
    var prng = std.Random.DefaultPrng.init(seed_base + 7);
    const r = prng.random();
    const dims = 1024;
    const n = 1000;
    var centres: [8][dims]f32 = undefined;
    for (&centres) |*c| for (c) |*x| {
        x.* = @floatCast(r.float(f64) * 2.0 - 1.0);
    };
    for ([_]se.Metric{ .dot, .cosine, .squared_l2 }) |metric| {
        var w: World = .{ .arena = .init(std.testing.allocator), .metric = metric, .dims = dims, .segs = &.{}, .tail = &.{}, .query = &.{} };
        defer w.deinit();
        const a = w.arena.allocator();
        const rows = try a.alloc(ts.Row, n);
        for (rows, 0..) |*row, i| {
            const v = try a.alloc(f32, dims);
            const c = &centres[i % 8];
            for (v, c) |*x, cx| x.* = cx + @as(f32, @floatCast((r.float(f64) - 0.5) * 0.1));
            row.* = .{ .partition = @intCast(i % 4), .id = try std.fmt.allocPrint(a, "row{d:0>4}", .{i}), .revision = 1, .vector = v };
        }
        w.segs = try a.alloc(SegData, 1);
        w.segs[0] = try makeSeg(a, r, metric, dims, rows);
        w.query = try a.alloc(f32, dims);
        for (w.query, &centres[3]) |*x, cx| x.* = cx + @as(f32, @floatCast((r.float(f64) - 0.5) * 0.1));
        const segs = try w.inputs(&.{.true_table});
        const authorised = [_]u32{ 0, 1, 2, 3 };
        const want = try bruteAll(a, metric, w.query, segs, &authorised, &.{});
        const run = try runSearch(a, .{ .names = names, .metric = metric, .query = w.query, .k = 10, .segments = segs, .authorised = &authorised }, .{});
        try std.testing.expect(run.result.complete);
        try expectSameHits(run.hits, want[0..10]);
        const share = @as(f64, @floatFromInt(run.result.stage_q_pruned)) / @as(f64, @floatFromInt(n));
        std.debug.print("canopy-search-exact lemma-c {s}: {d}/{d} rows never reached f64 ({d:.1}%), f64 {d}, f64-pruned {d}, exact {d}\n", .{
            @tagName(metric), run.result.stage_q_pruned, n, share * 100.0, run.result.f64_rows, run.result.f64_pruned, run.result.exact_scored,
        });
        try std.testing.expect(share > 0.5);
    }
}

// ---------------------------------------------------------------------------------------------
// Refusals

test "refusals are typed and leave no result" {
    var w = try fixtureWorld(.cosine);
    defer w.deinit();
    const a = w.arena.allocator();
    const segs = try w.inputs(&.{.true_table});
    const base: se.Input = .{ .names = names, .metric = .cosine, .query = w.query, .k = 3, .segments = segs, .authorised = &.{ 0, 1 }, .tail = w.tail };
    var in = base;
    in.query = &.{};
    try std.testing.expectError(error.InvalidInput, runSearch(a, in, .{}));
    in = base;
    in.query = &[_]f32{ 1, std.math.nan(f32), 0, 0 };
    try std.testing.expectError(error.NonFiniteInput, runSearch(a, in, .{}));
    in.query = &[_]f32{ 0, -0.0, 0, 0 };
    try std.testing.expectError(error.ZeroNorm, runSearch(a, in, .{}));
    in.query = &[_]f32{ 1, 2, 3 };
    try std.testing.expectError(error.DimensionMismatch, runSearch(a, in, .{}));
    in = base;
    var other = names;
    other.space_id[5] ^= 1;
    in.names = other;
    try std.testing.expectError(error.WrongSpace, runSearch(a, in, .{}));
    in = base;
    in.authorised = &.{ 1, 0 };
    try std.testing.expectError(error.InvalidAuthorisedList, runSearch(a, in, .{}));
    in.authorised = &.{ 1, 1 };
    try std.testing.expectError(error.InvalidAuthorisedList, runSearch(a, in, .{}));
    in = base;
    const bad_len = try a.dupe(se.SegmentInput, segs);
    bad_len[0].dead = &.{ 0, 0 };
    in.segments = bad_len;
    try std.testing.expectError(error.InvalidDeadBitmap, runSearch(a, in, .{}));
    bad_len[0].dead = &.{@as(u64, 1) << 8}; // 8 rows: bit 8 is padding
    try std.testing.expectError(error.InvalidDeadBitmap, runSearch(a, in, .{}));
    bad_len[0].dead = &.{};
    try std.testing.expectError(error.InvalidDeadBitmap, runSearch(a, in, .{}));
    in = base;
    const t = [_]se.TailRow{.{ .id = "", .partition = 0, .vector = w.query }};
    in.tail = &t;
    try std.testing.expectError(error.InvalidCandidate, runSearch(a, in, .{}));
    const t2 = [_]se.TailRow{.{ .id = "x", .partition = 1, .vector = &[_]f32{ 1, std.math.inf(f32), 0, 0 } }};
    in.tail = &t2;
    try std.testing.expectError(error.NonFiniteInput, runSearch(a, in, .{}));
    const t3 = [_]se.TailRow{.{ .id = "x", .partition = 0, .vector = &[_]f32{ 1, 0 } }};
    in.tail = &t3;
    try std.testing.expectError(error.DimensionMismatch, runSearch(a, in, .{}));
    const t4 = [_]se.TailRow{.{ .id = "x", .partition = 0, .vector = &[_]f32{ 0, 0, 0, 0 } }};
    in.tail = &t4;
    try std.testing.expectError(error.ZeroNorm, runSearch(a, in, .{}));
    const t5 = [_]se.TailRow{.{ .id = "\xff", .partition = 8, .vector = &[_]f32{std.math.nan(f32)} }};
    in.tail = &t5; // unauthorised: never read, no refusal
    _ = try runSearch(a, in, .{});
    in = base;
    in.seed = try vea.score(.dot, w.query, w.query);
    try std.testing.expectError(error.InvalidInput, runSearch(a, in, .{}));
    in.seed = try vea.score(.cosine, &[_]f32{ 2, 0, 0, 0 }, &[_]f32{ 1, 0, 0, 0 }); // other query norm
    try std.testing.expectError(error.InvalidInput, runSearch(a, in, .{}));
    // Short caller buffers.
    const sz = try se.sizes(base);
    var hits: [1]se.Hit = undefined;
    const work: se.Work = .{
        .u_codes = try a.alloc(i16, sz.dims),
        .rows4 = try a.alloc(f32, 4 * sz.dims),
        .candidates = try a.alloc(se.Candidate, sz.candidates),
        .scored = try a.alloc(se.Scored, sz.keep),
        .heap = try a.alloc(u32, sz.keep),
        .q8_off = try a.alloc(bool, sz.segments),
    };
    try std.testing.expectError(error.InvalidInput, se.search(base, .{}, work, &hits));
    var short = work;
    short.rows4 = work.rows4[0 .. 4 * sz.dims - 1];
    var hits3: [3]se.Hit = undefined;
    try std.testing.expectError(error.InvalidInput, se.search(base, .{}, short, &hits3));
    _ = try se.search(base, .{}, work, &hits3);
}

// ---------------------------------------------------------------------------------------------
// Threads

/// The threaded run against the run on one thread: same hits, labels, order and `complete`.
fn expectAsSerial(serial: Run, run: Run) !void {
    try std.testing.expectEqual(serial.result.complete, run.result.complete);
    try std.testing.expect(hitsEqual(serial.hits, run.hits));
    for (serial.hits, run.hits) |x, y| try std.testing.expect(std.meta.eql(x.score, y.score));
    try std.testing.expectEqual(serial.result.derived_corrupt, run.result.derived_corrupt);
    try std.testing.expectEqual(serial.result.derived_ignored, run.result.derived_ignored);
    try std.testing.expectEqual(serial.result.candidates, run.result.candidates);
    try std.testing.expectEqual(serial.result.stage_q_rows, run.result.stage_q_rows);
    if (run.result.serial_fallback) {
        try std.testing.expectEqual(serial.result.exact_scored, run.result.exact_scored);
        try std.testing.expectEqual(serial.result.label_scored, run.result.label_scored);
    } else {
        // The parts score every row the serial walk scores: the ground of the budget rule.
        try std.testing.expect(run.result.exact_scored >= serial.result.exact_scored);
    }
}

fn threaded(threads: usize, budget: usize) se.Options {
    return .{ .exact_budget = budget, .threads = threads, .min_rows_per_thread = 1 };
}

test "threads: 2,000 seeded queries per metric equal brute force and one thread at 2, 4 and 8" {
    var prng = std.Random.DefaultPrng.init(seed_base + 8);
    const r = prng.random();
    const unlimited = std.math.maxInt(usize);
    var per_metric = [_]usize{0} ** 3;
    var split: usize = 0;
    var cut: usize = 0;
    var budget_held: usize = 0;
    var seeded: usize = 0;
    var tail_rows: usize = 0;
    var tied: usize = 0;
    var case_no: usize = 0;
    while (std.mem.min(usize, &per_metric) < 2_000) : (case_no += 1) {
        var w = try randomWorld(r, case_no);
        defer w.deinit();
        const a = w.arena.allocator();
        per_metric[@intFromEnum(w.metric)] += 1;
        tail_rows += w.tail.len;
        const authorised = try randAuthorised(a, r);
        const variants = [_][]const Hint{ &.{.true_table}, &.{.none}, &.{.random_codes}, &.{ .none, .true_table, .random_codes } };
        const all = try bruteAll(a, w.metric, w.query, try w.inputs(&.{.none}), authorised, w.tail);
        for (all[0..all.len -| 1], all[@min(1, all.len)..]) |x, y| tied += @intFromBool(vea.compareScore(x.score, y.score) == .eq);
        var input: se.Input = .{
            .names = names,
            .metric = w.metric,
            .query = w.query,
            .k = r.uintLessThan(usize, all.len + 3),
            .segments = try w.inputs(variants[case_no % variants.len]),
            .authorised = authorised,
            .tail = w.tail,
        };
        var want = all[0..@min(input.k, all.len)];
        if (all.len > 0 and r.uintLessThan(u32, 3) == 0) {
            // A seed: rows strictly worse than it are left out.
            input.seed = all[r.uintLessThan(usize, all.len)].score;
            while (want.len > 0) : (want.len -= 1) {
                const o = vea.compareScore(want[want.len - 1].score, input.seed.?);
                if (o == .eq or (o == .lt) == (w.metric == .squared_l2)) break;
            }
            seeded += 1;
        }
        const full = try runSearch(a, input, .{});
        try std.testing.expect(full.result.complete);
        try expectSameHits(full.hits, want);
        // Budgets around the serial walk's own need, and one anywhere below the row count.
        const need = full.result.exact_scored;
        const near = if (case_no % 2 == 0) need -| 1 else need + 1 + r.uintLessThan(usize, 4);
        const budgets = [_]usize{ unlimited, if (case_no % 3 == 0) r.uintLessThan(usize, all.len + 1) else need, near };
        for (budgets) |budget| {
            const serial = try runSearch(a, input, .{ .exact_budget = budget });
            for ([_]usize{ 2, 4, 8 }) |t| {
                const run = try runSearch(a, input, threaded(t, budget));
                expectAsSerial(serial, run) catch |e| {
                    std.debug.print("case {d} metric {s} dims {d} k {d} threads {d} budget {d}\n", .{ case_no, @tagName(w.metric), w.dims, input.k, t, budget });
                    return e;
                };
                if (budget == unlimited) {
                    try std.testing.expect(run.result.complete and !run.result.serial_fallback);
                    try expectSameHits(run.hits, want);
                    split += @intFromBool(run.result.threads > 1);
                } else if (!run.result.complete) {
                    cut += 1;
                } else if (run.result.threads > 1) budget_held += 1;
            }
        }
    }
    std.debug.print("canopy-search-exact threads: dot {d} cosine {d} squared_l2 {d} queries; {d} threaded runs, {d} cut, {d} threaded inside a budget, {d} seeded, {d} ties\n", .{
        per_metric[@intFromEnum(se.Metric.dot)], per_metric[@intFromEnum(se.Metric.cosine)], per_metric[@intFromEnum(se.Metric.squared_l2)], split, cut, budget_held, seeded, tied,
    });
    try std.testing.expect(split > 10_000 and cut > 1_000 and budget_held > 1_000 and seeded > 1_000 and tail_rows > 1_000 and tied > 1_000);
}

/// One segment of `n` rows with small integer coordinates (many exact ties), `parts` partitions.
fn gridWorld(metric: se.Metric, r: std.Random, n: usize, dims: usize, parts: u32) !World {
    var w: World = .{ .arena = .init(std.testing.allocator), .metric = metric, .dims = dims, .segs = &.{}, .tail = &.{}, .query = &.{} };
    errdefer w.deinit();
    const a = w.arena.allocator();
    const rows = try a.alloc(ts.Row, n);
    for (rows, 0..) |*row, i| {
        const v = try a.alloc(f32, dims);
        for (v) |*x| x.* = @floatFromInt(r.intRangeAtMost(i32, -2, 2));
        v[0] = 3;
        row.* = .{ .partition = @intCast(i % parts), .id = try std.fmt.allocPrint(a, "g{d:0>5}", .{r.int(u16) ^ i << 16}), .revision = 1, .vector = v };
    }
    w.segs = try a.alloc(SegData, 1);
    w.segs[0] = try makeSeg(a, r, metric, dims, rows);
    w.query = try a.alloc(f32, dims);
    return w;
}

test "threads: overlapping walks over 4,000 rows with many exact ties and a dead part" {
    var prng = std.Random.DefaultPrng.init(seed_base + 9);
    const r = prng.random();
    for ([_]se.Metric{ .dot, .cosine, .squared_l2 }) |metric| {
        var w = try gridWorld(metric, r, 4_000, 6, 3);
        defer w.deinit();
        const a = w.arena.allocator();
        // The first quarter is dead: at 4 threads part 0 has no live row, at 8 parts 0 and 1.
        for (0..1_000) |i| w.segs[0].dead[i / 64] |= @as(u64, 1) << @intCast(i % 64);
        const authorised = [_]u32{ 0, 1, 2 };
        for (0..8) |qi| {
            for (w.query) |*x| x.* = @floatFromInt(r.intRangeAtMost(i32, -2, 2));
            w.query[1] = 1;
            const want = try bruteAll(a, metric, w.query, try w.inputs(&.{.none}), &authorised, &.{});
            try std.testing.expectEqual(@as(usize, 3_000), want.len);
            const k = ([_]usize{ 1, 10, 100, 3_000 })[qi % 4];
            for ([_]Hint{ .none, .true_table }) |h| {
                const segs = try w.inputs(&.{h});
                const input: se.Input = .{ .names = names, .metric = metric, .query = w.query, .k = k, .segments = segs, .authorised = &authorised };
                const serial = try runSearch(a, input, .{});
                try expectSameHits(serial.hits, want[0..k]);
                for ([_]usize{ 2, 4, 8 }) |t| {
                    const run = try runSearch(a, input, .{ .threads = t, .min_rows_per_thread = 500 });
                    try std.testing.expectEqual(t, run.result.threads);
                    try expectAsSerial(serial, run);
                }
            }
        }
    }
}

test "threads: a wrong row in either of two tables is caught in any part" {
    var prng = std.Random.DefaultPrng.init(seed_base + 10);
    const r = prng.random();
    for ([_]se.Metric{ .dot, .cosine, .squared_l2 }) |metric| {
        for (0..20) |round| {
            var w: World = .{ .arena = .init(std.testing.allocator), .metric = metric, .dims = 64, .segs = &.{}, .tail = &.{}, .query = &.{} };
            defer w.deinit();
            const a = w.arena.allocator();
            w.segs = try a.alloc(SegData, 2);
            for (w.segs, 0..) |*sd, si| {
                const rows = try a.alloc(ts.Row, 40);
                for (rows, 0..) |*row, i| {
                    const v = try a.alloc(f32, 64);
                    for (v) |*x| x.* = @floatCast(r.float(f64) * 2.0 - 1.0);
                    row.* = .{ .partition = 0, .id = try std.fmt.allocPrint(a, "s{d}r{d:0>2}", .{ si, i }), .revision = 1, .vector = v };
                }
                sd.* = try makeSeg(a, r, metric, 64, rows);
            }
            const bad_seg = round % 2;
            const best = r.uintLessThan(usize, 40);
            w.query = try a.alloc(f32, 64);
            _ = w.segs[bad_seg].seg.readRowVector(best, w.query);
            for (w.query) |*x| x.* += @floatCast((r.float(f64) - 0.5) * 0.01);
            const want = try bruteAll(a, metric, w.query, try w.inputs(&.{.none}), &.{0}, &.{});
            try std.testing.expectEqualStrings(w.segs[bad_seg].seg.rowId(best), want[0].id);
            const blob = try q8.decode(w.segs[bad_seg].q8_true);
            // Another row gets the codes and stats of the best row: its interval is far from its score.
            const buf = w.segs[bad_seg].q8_true;
            const other = (best + r.intRangeAtMost(usize, 1, 39)) % 40;
            const stat = q8.rowStatBytes(blob.metric);
            @memcpy(buf[blob.codes_offset + other * 64 ..][0..64], buf[blob.codes_offset + best * 64 ..][0..64]);
            @memcpy(buf[blob.stats_offset + other * stat ..][0..stat], buf[blob.stats_offset + best * stat ..][0..stat]);
            restampDigest(w.segs[bad_seg].q8_true);
            const input: se.Input = .{ .names = names, .metric = metric, .query = w.query, .k = 3, .segments = try w.inputs(&.{.true_table}), .authorised = &.{0} };
            for ([_]usize{ 1, 2, 4, 8 }) |t| {
                // Without a budget the parts start again; with one below the row count the serial walk answers.
                for ([_]usize{ std.math.maxInt(usize), 79 }) |budget| {
                    const run = try runSearch(a, input, threaded(t, budget));
                    try std.testing.expect(run.result.complete);
                    try std.testing.expectEqual(t > 1 and budget == 79, run.result.serial_fallback);
                    try std.testing.expectEqual(@as(usize, 1), run.result.derived_corrupt);
                    try std.testing.expectEqual(@as(usize, 1), run.result.restarts);
                    try std.testing.expectEqual(@as(usize, 40), run.result.stage_q_rows); // the other table
                    try expectSameHits(run.hits, want[0..3]);
                }
            }
        }
    }
}

test "threads: an error in one part is returned, never a partial answer" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const n = 64;
    for ([_]usize{ 0, 31, 32, 63 }) |zero_row| {
        // A zero row in a cosine space; the store refuses one, the segment format does not.
        const rows = try a.alloc(ts.Row, n);
        for (rows, 0..) |*row, i| {
            const v = try a.dupe(f32, &[_]f32{ 1, @floatFromInt(i), 0, 2 });
            if (i == zero_row) @memset(v, 0);
            row.* = .{ .partition = 0, .id = try std.fmt.allocPrint(a, "z{d:0>2}", .{i}), .revision = 1, .vector = v };
        }
        const truth: ts.Input = .{ .space_id = space_id, .dims = 4, .rows = rows };
        const bytes = try a.alloc(u8, try ts.encodedLen(truth));
        _ = try ts.encode(truth, bytes);
        const segs = [_]se.SegmentInput{.{ .segment = try ts.decode(bytes), .dead = &.{0} }};
        const input: se.Input = .{ .names = names, .metric = .cosine, .query = &.{ 1, 1, 1, 1 }, .k = 5, .segments = &segs, .authorised = &.{0} };
        for ([_]usize{ 1, 2, 4, 8 }) |t| {
            try std.testing.expectError(error.ZeroNorm, runSearch(a, input, threaded(t, std.math.maxInt(usize))));
            // A budget that cuts the serial walk before the zero row: its answer, at every count.
            const serial = runSearch(a, input, .{ .exact_budget = 6 });
            const run = runSearch(a, input, threaded(t, 6));
            if (serial) |s| try expectAsSerial(s, try run) else |e| try std.testing.expectError(e, run);
        }
    }
}

test "threads: parts whose thread cannot be started are done by the caller" {
    var prng = std.Random.DefaultPrng.init(seed_base + 11);
    const r = prng.random();
    var w = try gridWorld(.dot, r, 2_000, 6, 1);
    defer w.deinit();
    const a = w.arena.allocator();
    for (w.query) |*x| x.* = 1;
    const input: se.Input = .{ .names = names, .metric = .dot, .query = w.query, .k = 10, .segments = try w.inputs(&.{.none}), .authorised = &.{0} };
    const serial = try runSearch(a, input, .{});
    const options = threaded(4, std.math.maxInt(usize));
    const sz = (try se.sizes(input)).forOptions(options);
    const work = try allocWork(a, sz);
    const hits = try a.alloc(se.Hit, sz.hits);
    // No process and no address space left: starting a thread fails for real. The search allocates
    // nothing, so it still runs.
    const posix = std.posix;
    const nproc = try posix.getrlimit(.NPROC);
    const space = try posix.getrlimit(.AS);
    try posix.setrlimit(.NPROC, .{ .cur = 0, .max = nproc.max });
    try posix.setrlimit(.AS, .{ .cur = 0, .max = space.max });
    const res = se.search(input, options, work, hits);
    try posix.setrlimit(.AS, space);
    try posix.setrlimit(.NPROC, nproc);
    const result = try res;
    try std.testing.expectEqual(@as(usize, 1), result.threads);
    try std.testing.expect(!result.serial_fallback);
    try expectAsSerial(serial, .{ .result = result, .hits = hits[0..result.count] });
}

test "threads: sizes grow with the threads, few rows use fewer, short buffers are refused" {
    var prng = std.Random.DefaultPrng.init(seed_base + 12);
    const r = prng.random();
    var w = try gridWorld(.dot, r, 1_100, 6, 1);
    defer w.deinit();
    const a = w.arena.allocator();
    for (w.query) |*x| x.* = 1;
    const input: se.Input = .{ .names = names, .metric = .dot, .query = w.query, .k = 10, .segments = try w.inputs(&.{.none}), .authorised = &.{0} };
    const sz = try se.sizes(input);
    try std.testing.expectEqual(@as(usize, 1), sz.threads(.{}));
    try std.testing.expectEqual(@as(usize, 1), sz.threads(.{ .threads = 0 }));
    try std.testing.expectEqual(@as(usize, 2), sz.threads(.{ .threads = 8 })); // 1,100 rows, 512 each
    try std.testing.expectEqual(se.max_threads, sz.threads(.{ .threads = 1_000, .min_rows_per_thread = 0 }));
    const one = sz.forOptions(.{});
    try std.testing.expectEqual(se.WorkSizes{ .u_codes = 6, .rows4 = 24, .candidates = 1_100, .scored = 10, .heap = 10, .q8_off = 1, .parts = 0, .hits = 10 }, one);
    const four: se.Options = .{ .threads = 4, .min_rows_per_thread = 1 };
    const need = sz.forOptions(four);
    try std.testing.expectEqual(se.WorkSizes{ .u_codes = 6, .rows4 = 96, .candidates = 1_100, .scored = 40, .heap = 40, .q8_off = 1, .parts = 4, .hits = 10 }, need);
    const work = try allocWork(a, need);
    const hits = try a.alloc(se.Hit, need.hits);
    inline for (.{ "rows4", "scored", "heap", "parts" }) |field| {
        var short = work;
        @field(short, field).len -= 1;
        try std.testing.expectError(error.InvalidInput, se.search(input, four, short, hits));
    }
    _ = try se.search(input, four, work, hits);
}
