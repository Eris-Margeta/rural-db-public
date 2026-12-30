//! Canopy CV-11 tests: graph build `canopy-vamana/1` and the C-GRAPH codec
//! `rural.canopy.vector-graph/1` (graph_build.zig; VEC-1 sections 6.2, 6.3, 5.4, 11.2 items 3, 4).
//!   a. the same bytes at 1, 8 and 36 threads for every fixture and >= 100 seeded parts per metric;
//!   b. frozen digest per metric (seeded 2,000 x 64) and full frozen bytes of a 40-row graph;
//!   c. >= 500 seeded parts (n 1..300, dims 1..64, R 2..16, L_build >= R, alpha 1..2) equal the
//!      slow sequential reference below byte for byte;
//!   d. list invariants, parts below min_rows, n = 1, all-equal rows;
//!   e. dot augmentation bounds at D = 65,536 with max codes, u128 RobustPrune compare;
//!   f. datum: 100,000 x 1,024 cosine at 16 threads (only with RURAL_CANOPY_GRAPH_BENCH=1);
//!   g. typed refusals, seeded decoder fuzz (>= 10^5 inputs), registry row accepted.
//! The reference (`Ref`) is written from VEC-1 section 6.3 alone: one point at a time in round
//! order, plain loops and linear scans, its own SHA-256 key preimage, integer square root and
//! rounding, no kernels and no code shared with graph_build.zig. The library is reached as
//! @import("rural").
const std = @import("std");
const rural = @import("rural");
const gb = rural.canopy_vector_graph_build;
const q8 = rural.canopy_vector_q8;
const ts = rural.canopy_vector_truth_segment;
const d2 = rural.canopy_vector_definition2;
const vf = rural.vector_formats;
const Sha256 = std.crypto.hash.sha2.Sha256;
const own_source = @embedFile("graph_build.zig");
const alloc = std.testing.allocator;

// ---- seeded data -----------------------------------------------------------------------------

const Mix = struct {
    s: u64,
    fn next(self: *Mix) u64 {
        self.s +%= 0x9E3779B97F4A7C15;
        var z = self.s;
        z = (z ^ (z >> 30)) *% 0xBF58476D1CE4E5B9;
        z = (z ^ (z >> 27)) *% 0x94D049BB133111EB;
        return z ^ (z >> 31);
    }
    fn below(self: *Mix, n: u64) u64 {
        return self.next() % n;
    }
    fn range(self: *Mix, lo: u64, hi: u64) u64 {
        return lo + self.below(hi - lo + 1);
    }
    /// Uniform in [-1, 1) on a 2^-23 grid (exact f32).
    fn unit(self: *Mix) f32 {
        const m: i32 = @intCast(self.next() >> 40); // 24 bits
        return @as(f32, @floatFromInt(m - (1 << 23))) * 0x1p-23;
    }
};

const Kind = enum { uniform, small_ints, clustered };

const Data = struct {
    flat: []f32,
    rows: [][]const f32,
    ranges: []q8.PartRange,
    entries: []ts.PartEntry,
    q8_bytes: []u8,
    blob: q8.Blob,

    fn deinit(self: *Data) void {
        alloc.free(self.flat);
        alloc.free(self.rows);
        alloc.free(self.ranges);
        alloc.free(self.entries);
        alloc.free(self.q8_bytes);
    }
};

fn truthDigestFor(seed: u64) q8.Digest {
    var d: q8.Digest = undefined;
    d[0] = 1;
    var m: Mix = .{ .s = seed ^ 0x7275_7261_6c00 };
    for (d[1..]) |*b| b.* = @truncate(m.next());
    return d;
}

/// Seeded rows; `part_sizes` gives the parts (partitions 3, 10, 17, ...). Cosine rows are never 0.
fn makeData(metric: q8.Metric, dims: u32, part_sizes: []const u32, kind: Kind, seed: u64) !Data {
    var total: usize = 0;
    for (part_sizes) |s| total += s;
    var m: Mix = .{ .s = seed };
    const flat = try alloc.alloc(f32, total * dims);
    errdefer alloc.free(flat);
    const centres = 8;
    var cent: [centres * 64]f32 = undefined;
    for (&cent) |*c| c.* = m.unit();
    for (0..total) |i| {
        const row = flat[i * dims ..][0..dims];
        const ci = m.below(centres);
        // occasional exact duplicate of the previous row (ties)
        if (i > 0 and m.below(8) == 0) {
            @memcpy(row, flat[(i - 1) * dims ..][0..dims]);
            continue;
        }
        for (row, 0..) |*x, j| x.* = switch (kind) {
            .uniform => m.unit(),
            .small_ints => @floatFromInt(@as(i32, @intCast(m.below(5))) - 2),
            .clustered => cent[ci * 64 + (j % 64)] + m.unit() * 0.125,
        };
        if (metric == .cosine) {
            var nz = false;
            for (row) |x| nz = nz or x != 0;
            if (!nz) row[0] = 1;
        }
    }
    const rows = try alloc.alloc([]const f32, total);
    errdefer alloc.free(rows);
    for (rows, 0..) |*r, i| r.* = flat[i * dims ..][0..dims];
    const ranges = try alloc.alloc(q8.PartRange, part_sizes.len);
    errdefer alloc.free(ranges);
    const entries = try alloc.alloc(ts.PartEntry, part_sizes.len);
    errdefer alloc.free(entries);
    var first: u32 = 0;
    for (part_sizes, 0..) |s, i| {
        ranges[i] = .{ .first_row = first, .row_count = s };
        entries[i] = .{ .partition = 3 + 7 * @as(u32, @intCast(i)), .first_row = first, .row_count = s, .merkle_root = @splat(0) };
        first += s;
    }
    const input: q8.RawInput = .{ .truth_digest = truthDigestFor(seed), .metric = metric, .dims = dims, .parts = ranges, .vectors = rows };
    const len = try q8.encodedLen(metric, dims, @intCast(total), @intCast(part_sizes.len));
    const bytes = try alloc.alloc(u8, len);
    errdefer alloc.free(bytes);
    _ = try q8.buildParallel(input, bytes, 8);
    return .{ .flat = flat, .rows = rows, .ranges = ranges, .entries = entries, .q8_bytes = bytes, .blob = try q8.decode(bytes) };
}

fn buildAlloc(data: *const Data, p: gb.Params, threads: usize, trace: ?*gb.Trace) ![]u8 {
    const len = try gb.encodedLen(&data.blob, data.entries, p);
    const out = try alloc.alloc(u8, len);
    errdefer alloc.free(out);
    const words = try gb.workLen(&data.blob, data.entries, p, threads);
    const work = try alloc.alloc(u64, words);
    defer alloc.free(work);
    const got = try gb.build(&data.blob, data.entries, p, out, work, threads, trace);
    try std.testing.expectEqual(len, got.len);
    return out;
}

fn hex8(bytes: []const u8) u64 {
    var h: [32]u8 = undefined;
    Sha256.hash(bytes, &h, .{});
    return std.mem.readInt(u64, h[0..8], .big);
}

fn hexBytes(comptime s: []const u8) [s.len / 2]u8 {
    @setEvalBranchQuota(2_000_000);
    var out: [s.len / 2]u8 = undefined;
    for (0..out.len) |i| out[i] = std.fmt.parseInt(u8, s[2 * i ..][0..2], 16) catch unreachable;
    return out;
}

// ---- slow sequential reference (VEC-1 section 6.3) --------------------------------------------

const Ref = struct {
    const none: u32 = 0xFFFF_FFFF;

    const Item = struct { d: u64, o: u32, done: bool = false };

    fn before(a: Item, b: Item) bool {
        if (a.d != b.d) return a.d < b.d;
        return a.o < b.o;
    }

    fn isqrtRef(x: u64) u64 {
        var s: u64 = @intFromFloat(@sqrt(@as(f64, @floatFromInt(x))));
        while (s * s > x) s -= 1;
        while ((s + 1) * (s + 1) <= x) s += 1;
        return s;
    }

    /// Nearest integer to s/n, halves to the even one (written as a comparison of the two
    /// neighbouring integers).
    fn roundDiv(s: i64, n: i64) i64 {
        const lo = @divFloor(s, n);
        const hi = lo + 1;
        const dlo = s - lo * n; // n * (s/n - lo)
        const dhi = hi * n - s;
        if (dlo < dhi) return lo;
        if (dhi < dlo) return hi;
        return if (@rem(lo, 2) == 0) lo else hi;
    }

    const Part = struct {
        n: u32,
        dims: usize,
        t: []const i8,
        e: []u64,

        fn dist(self: *const Part, a: u32, b: u32) u64 {
            var s: i64 = 0;
            for (0..self.dims) |j| {
                const x: i64 = self.t[a * self.dims + j];
                const y: i64 = self.t[b * self.dims + j];
                s += (x - y) * (x - y);
            }
            const de: i64 = @as(i64, @intCast(self.e[a])) - @as(i64, @intCast(self.e[b]));
            return @intCast(s + de * de);
        }
    };

    /// RobustPrune over a candidate set V (any order), written literally.
    fn prune(pt: *const Part, p: u32, cands: []const u32, an: u64, ad: u64, r: usize, out: []u32) !void {
        var v = try alloc.dupe(u32, cands);
        defer alloc.free(v);
        var vlen = v.len;
        var kept: usize = 0;
        while (vlen > 0 and kept < r) {
            var best: usize = 0;
            for (1..vlen) |i| {
                if (before(.{ .d = pt.dist(p, v[i]), .o = v[i] }, .{ .d = pt.dist(p, v[best]), .o = v[best] })) best = i;
            }
            const star = v[best];
            out[kept] = star;
            kept += 1;
            v[best] = v[vlen - 1];
            vlen -= 1;
            var w: usize = 0;
            for (0..vlen) |i| {
                const c = v[i];
                const lhs: u128 = @as(u128, an * an) * pt.dist(star, c);
                const rhs: u128 = @as(u128, ad * ad) * pt.dist(p, c);
                if (lhs <= rhs) continue;
                v[w] = c;
                w += 1;
            }
            vlen = w;
        }
        for (out[kept..]) |*x| x.* = none;
    }

    fn contains(list: []const u32, x: u32) bool {
        for (list) |y| if (y == x) return true;
        return false;
    }

    fn used(list: []const u32) []const u32 {
        var k: usize = 0;
        while (k < list.len and list[k] != none) k += 1;
        return list[0..k];
    }

    /// Beam search of width l from entry over `snap`; returns the expanded nodes.
    fn search(pt: *const Part, snap: []const u32, r: usize, l: usize, entry: u32, p: u32) ![]u32 {
        var beam: std.ArrayList(Item) = .empty;
        defer beam.deinit(alloc);
        var visited: std.ArrayList(u32) = .empty;
        errdefer visited.deinit(alloc);
        try beam.append(alloc, .{ .d = pt.dist(p, entry), .o = entry });
        while (true) {
            var pick: ?usize = null;
            for (beam.items, 0..) |it, i| {
                if (it.done) continue;
                if (pick == null or before(it, beam.items[pick.?])) pick = i;
            }
            const i = pick orelse break;
            beam.items[i].done = true;
            const node = beam.items[i].o;
            try visited.append(alloc, node);
            for (used(snap[node * r ..][0..r])) |nb| {
                var known = contains(visited.items, nb);
                for (beam.items) |it| known = known or it.o == nb;
                if (known) continue;
                try beam.append(alloc, .{ .d = pt.dist(p, nb), .o = nb });
            }
            std.mem.sort(Item, beam.items, {}, struct {
                fn lt(_: void, a: Item, b: Item) bool {
                    return before(a, b);
                }
            }.lt);
            if (beam.items.len > l) beam.shrinkRetainingCapacity(l);
        }
        return visited.toOwnedSlice(alloc);
    }

    fn sortByDist(pt: *const Part, p: u32, list: []u32) void {
        // insertion sort by (d2, ordinal)
        var i: usize = 1;
        while (i < list.len) : (i += 1) {
            var j = i;
            while (j > 0 and before(.{ .d = pt.dist(p, list[j]), .o = list[j] }, .{ .d = pt.dist(p, list[j - 1]), .o = list[j - 1] })) : (j -= 1) {
                std.mem.swap(u32, &list[j], &list[j - 1]);
            }
        }
    }

    fn orderKey(seed: u64, partition: u32, ordinal: u32) [32]u8 {
        var pre: [1 + 21 + 1 + 8 + 4 + 4]u8 = undefined;
        pre[0] = 21;
        @memcpy(pre[1..22], "rural.canopy.stream/1");
        pre[22] = 4;
        std.mem.writeInt(u64, pre[23..31], seed, .little);
        std.mem.writeInt(u32, pre[31..35], partition, .little);
        std.mem.writeInt(u32, pre[35..39], ordinal, .little);
        var k: [32]u8 = undefined;
        Sha256.hash(&pre, &k, .{});
        return k;
    }

    /// Returns (entry, adjacency n x R).
    fn buildPart(q: *const q8.Blob, part: ts.PartEntry, p: gb.Params, adj: []u32) !u32 {
        const n = part.row_count;
        const dims: usize = q.dims;
        const t = q.rowCodes(part.first_row).ptr[0 .. n * dims];
        const e = try alloc.alloc(u64, n);
        defer alloc.free(e);
        @memset(e, 0);
        if (q.metric == .dot) {
            var norms = try alloc.alloc(u64, n);
            defer alloc.free(norms);
            var m2: u64 = 0;
            for (0..n) |i| {
                var s: u64 = 0;
                for (0..dims) |j| {
                    const x: i64 = t[i * dims + j];
                    s += @intCast(x * x);
                }
                norms[i] = s;
                if (s > m2) m2 = s;
            }
            for (0..n) |i| e[i] = isqrtRef(m2 - norms[i]);
        }
        const pt: Part = .{ .n = n, .dims = dims, .t = t, .e = e };

        // order
        const Keyed = struct { k: [32]u8, o: u32 };
        const keyed = try alloc.alloc(Keyed, n);
        defer alloc.free(keyed);
        for (keyed, 0..) |*k, i| k.* = .{ .k = orderKey(p.seed, part.partition, @intCast(i)), .o = @intCast(i) };
        std.mem.sort(Keyed, keyed, {}, struct {
            fn lt(_: void, a: Keyed, b: Keyed) bool {
                for (a.k, b.k) |x, y| if (x != y) return x < y;
                return a.o < b.o;
            }
        }.lt);

        // entry: nearest row to the integer centroid
        const cen = try alloc.alloc(i64, dims + 1);
        defer alloc.free(cen);
        for (0..dims + 1) |j| {
            var s: i64 = 0;
            for (0..n) |i| s += if (j < dims) @as(i64, t[i * dims + j]) else @as(i64, @intCast(e[i]));
            cen[j] = roundDiv(s, n);
        }
        var entry: u32 = 0;
        var best: ?u64 = null;
        for (0..n) |i| {
            var s: i64 = 0;
            for (0..dims + 1) |j| {
                const x: i64 = if (j < dims) t[i * dims + j] else @intCast(e[i]);
                s += (x - cen[j]) * (x - cen[j]);
            }
            const d: u64 = @intCast(s);
            if (best == null or d < best.?) {
                best = d;
                entry = @intCast(i);
            }
        }

        const r: usize = p.r;
        @memset(adj, none);
        const snap = try alloc.alloc(u32, n * r);
        defer alloc.free(snap);
        const c: u32 = @max(1, n / 50);
        var pass: usize = 0;
        while (pass < 2) : (pass += 1) {
            const an: u64 = if (pass == 0) 1 else p.alpha_num;
            const ad: u64 = if (pass == 0) 1 else p.alpha_den;
            var m: u32 = 0;
            while (m < n) {
                const size: u32 = if (pass == 0) @min(@max(1, m), c, n - m) else @min(c, n - m);
                const pts = keyed[m .. m + size];
                @memcpy(snap, adj);
                const fresh = try alloc.alloc(u32, size * r);
                defer alloc.free(fresh);
                // (1)-(2), one point at a time against the snapshot
                for (pts, 0..) |kp, j| {
                    const pp = kp.o;
                    const vis = try search(&pt, snap, r, p.l_build, entry, pp);
                    defer alloc.free(vis);
                    var cands: std.ArrayList(u32) = .empty;
                    defer cands.deinit(alloc);
                    for (vis) |v| if (v != pp and !contains(cands.items, v)) try cands.append(alloc, v);
                    for (used(snap[pp * r ..][0..r])) |v| if (v != pp and !contains(cands.items, v)) try cands.append(alloc, v);
                    try prune(&pt, pp, cands.items, an, ad, r, fresh[j * r ..][0..r]);
                }
                // (3)
                for (pts, 0..) |kp, j| @memcpy(adj[kp.o * r ..][0..r], fresh[j * r ..][0..r]);
                // (4) targets ascending; sources ascending, unique
                for (0..n) |ti| {
                    const target: u32 = @intCast(ti);
                    var sources: std.ArrayList(u32) = .empty;
                    defer sources.deinit(alloc);
                    for (pts, 0..) |kp, j| {
                        if (contains(used(fresh[j * r ..][0..r]), target) and !contains(sources.items, kp.o)) try sources.append(alloc, kp.o);
                    }
                    if (sources.items.len == 0) continue;
                    std.mem.sort(u32, sources.items, {}, std.sort.asc(u32));
                    var merged: std.ArrayList(u32) = .empty;
                    defer merged.deinit(alloc);
                    try merged.appendSlice(alloc, used(adj[target * r ..][0..r]));
                    for (sources.items) |s| if (!contains(merged.items, s)) try merged.append(alloc, s);
                    const dst = adj[target * r ..][0..r];
                    if (merged.items.len <= r) {
                        sortByDist(&pt, target, merged.items);
                        for (dst, 0..) |*x, i| x.* = if (i < merged.items.len) merged.items[i] else none;
                    } else {
                        try prune(&pt, target, merged.items, an, ad, r, dst);
                    }
                }
                m += size;
            }
        }
        return entry;
    }

    fn build(q: *const q8.Blob, parts: []const ts.PartEntry, p: gb.Params) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(alloc);
        const dom = "rural.canopy.vector-graph/1";
        try out.append(alloc, dom.len);
        try out.appendSlice(alloc, dom);
        try out.append(alloc, 1);
        try out.appendSlice(alloc, &q.truth_digest);
        try out.appendSlice(alloc, &q.digest);
        var b2: [2]u8 = undefined;
        for ([_]u16{ p.r, p.l_build, p.alpha_num, p.alpha_den }) |v| {
            std.mem.writeInt(u16, &b2, v, .little);
            try out.appendSlice(alloc, &b2);
        }
        var b8: [8]u8 = undefined;
        std.mem.writeInt(u64, &b8, p.seed, .little);
        try out.appendSlice(alloc, &b8);
        try out.append(alloc, @intFromEnum(q.metric));
        var b4: [4]u8 = undefined;
        for (parts) |part| {
            if (part.row_count < p.min_rows) continue;
            const adj = try alloc.alloc(u32, @as(usize, part.row_count) * p.r);
            defer alloc.free(adj);
            const entry = try buildPart(q, part, p, adj);
            for ([_]u32{ part.partition, part.row_count, entry }) |v| {
                std.mem.writeInt(u32, &b4, v, .little);
                try out.appendSlice(alloc, &b4);
            }
            for (adj) |v| {
                std.mem.writeInt(u32, &b4, v, .little);
                try out.appendSlice(alloc, &b4);
            }
        }
        var h: [32]u8 = undefined;
        Sha256.hash(out.items, &h, .{});
        try out.append(alloc, 1);
        try out.appendSlice(alloc, &h);
        return out.toOwnedSlice(alloc);
    }
};

// ---- invariant check (independent of the decoder) --------------------------------------------

fn refDist(q: *const q8.Blob, part: ts.PartEntry, a: u32, b: u32) u64 {
    const dims = q.dims;
    const ta = q.rowCodes(part.first_row + a);
    const tb = q.rowCodes(part.first_row + b);
    var s: i64 = 0;
    for (0..dims) |j| {
        const x: i64 = ta[j];
        const y: i64 = tb[j];
        s += (x - y) * (x - y);
    }
    if (q.metric == .dot) {
        var m2: i64 = 0;
        for (0..part.row_count) |i| {
            var nn: i64 = 0;
            for (q.rowCodes(part.first_row + @as(u32, @intCast(i)))) |x| nn += @as(i64, x) * x;
            m2 = @max(m2, nn);
        }
        var na: i64 = 0;
        var nb: i64 = 0;
        for (ta) |x| na += @as(i64, x) * x;
        for (tb) |x| nb += @as(i64, x) * x;
        const ea: i64 = @intCast(Ref.isqrtRef(@intCast(m2 - na)));
        const eb: i64 = @intCast(Ref.isqrtRef(@intCast(m2 - nb)));
        s += (ea - eb) * (ea - eb);
    }
    return @intCast(s);
}

/// Every list: within R, ordinals < n, no self edge, no duplicate, unused only at the tail,
/// ascending by (d2, ordinal). Parts below min_rows have no record.
fn checkInvariants(data: *const Data, p: gb.Params, bytes: []const u8) !void {
    const g = try gb.decode(bytes, &data.blob, data.entries, p.min_rows);
    var it = g.parts();
    var graphs: usize = 0;
    for (data.entries) |part| {
        if (part.row_count < p.min_rows) continue;
        const pg = it.next() orelse return error.MissingPart;
        graphs += 1;
        try std.testing.expectEqual(part.partition, pg.partition);
        try std.testing.expectEqual(part.row_count, pg.n);
        try std.testing.expect(pg.entry < pg.n);
        for (0..pg.n) |ii| {
            const i: u32 = @intCast(ii);
            const deg = pg.degree(i);
            try std.testing.expect(deg <= p.r);
            for (deg..p.r) |s| try std.testing.expectEqual(gb.no_edge, pg.neighbor(i, s));
            var prev_d: u64 = 0;
            var prev_o: u32 = 0;
            for (0..deg) |s| {
                const v = pg.neighbor(i, s);
                try std.testing.expect(v < pg.n and v != i);
                for (0..s) |s2| try std.testing.expect(pg.neighbor(i, s2) != v);
                // distance order is checked with the plain distance only on small parts
                if (pg.n <= 64) {
                    const d = refDist(&data.blob, part, i, v);
                    if (s > 0) try std.testing.expect(prev_d < d or (prev_d == d and prev_o < v));
                    prev_d = d;
                    prev_o = v;
                }
            }
        }
    }
    try std.testing.expect(it.next() == null);
    try std.testing.expectEqual(@as(u32, @intCast(graphs)), g.graph_parts);
}

// ---- a, c: thread independence and the sequential reference ---------------------------------

const metrics = [_]q8.Metric{ .dot, .cosine, .squared_l2 };

test "c: >= 500 seeded parts equal the sequential reference byte for byte" {
    var m: Mix = .{ .s = 0xC0FFEE11 };
    var parts_checked: usize = 0;
    var blobs: usize = 0;
    while (parts_checked < 504) : (blobs += 1) {
        const metric = metrics[blobs % 3];
        const dims: u32 = @intCast(m.range(1, 64));
        var sizes: [4]u32 = undefined;
        const np = m.range(1, 4);
        for (sizes[0..np]) |*s| s.* = @intCast(m.range(1, 300));
        const kind: Kind = @enumFromInt(m.below(3));
        var data = try makeData(metric, dims, sizes[0..np], kind, m.next());
        defer data.deinit();
        const r: u16 = @intCast(m.range(2, 16));
        const den: u16 = @intCast(m.range(1, 8));
        const p: gb.Params = .{
            .r = r,
            .l_build = @intCast(m.range(r, 3 * @as(u64, r))),
            .alpha_den = den,
            .alpha_num = @intCast(m.range(den, 2 * @as(u64, den))),
            .min_rows = if (m.below(4) == 0) @intCast(m.range(1, 200)) else 1,
            .seed = m.next() | 1,
        };
        const threads: usize = @intCast(m.range(1, 8));
        const got = try buildAlloc(&data, p, threads, null);
        defer alloc.free(got);
        const want = try Ref.build(&data.blob, data.entries, p);
        defer alloc.free(want);
        if (!std.mem.eql(u8, want, got)) {
            std.debug.print("reference mismatch: blob {d} metric {s} dims {d} p {any}\n", .{ blobs, @tagName(metric), dims, p });
            return error.ReferenceMismatch;
        }
        try checkInvariants(&data, p, got);
        for (data.entries) |e| {
            if (e.row_count >= p.min_rows) parts_checked += 1;
        }
    }
    try std.testing.expect(parts_checked >= 500);
}

test "a: same bytes at 1, 8 and 36 threads on >= 100 seeded parts per metric" {
    var m: Mix = .{ .s = 0xA11_7EAD5 };
    for (metrics) |metric| {
        var parts_checked: usize = 0;
        while (parts_checked < 100) {
            const dims: u32 = @intCast(m.range(1, 48));
            var sizes: [4]u32 = undefined;
            for (&sizes) |*s| s.* = @intCast(m.range(1, 700));
            var data = try makeData(metric, dims, &sizes, @enumFromInt(m.below(3)), m.next());
            defer data.deinit();
            const r: u16 = @intCast(m.range(2, 12));
            const p: gb.Params = .{ .r = r, .l_build = r + @as(u16, @intCast(m.below(16))), .alpha_num = 6, .alpha_den = 5, .min_rows = 1, .seed = m.next() | 1 };
            const one = try buildAlloc(&data, p, 1, null);
            defer alloc.free(one);
            for ([_]usize{ 8, 36 }) |t| {
                const other = try buildAlloc(&data, p, t, null);
                defer alloc.free(other);
                try std.testing.expectEqualSlices(u8, one, other);
            }
            parts_checked += sizes.len;
        }
    }
}

// ---- b: frozen fixtures ----------------------------------------------------------------------

const fixture_params: gb.Params = .{ .r = 16, .l_build = 32, .alpha_num = 6, .alpha_den = 5, .min_rows = 1, .seed = 0x5EED };

const frozen_digests = [_]struct { metric: q8.Metric, digest: u64 }{
    .{ .metric = .dot, .digest = 0x68f8ba890a258490 },
    .{ .metric = .cosine, .digest = 0x05b93ca07d368197 },
    .{ .metric = .squared_l2, .digest = 0xd1c8c0f11d5ac5d2 },
};

test "b: frozen digest per metric on a seeded 2,000 x 64 set, same at 1, 8 and 36 threads" {
    var mismatches: usize = 0;
    for (frozen_digests) |f| {
        var data = try makeData(f.metric, 64, &.{2000}, .clustered, 0x2000_0064);
        defer data.deinit();
        var trace: gb.Trace = .{};
        const one = try buildAlloc(&data, fixture_params, 1, &trace);
        defer alloc.free(one);
        std.debug.print("fixture {s}: digest {x:0>16} len {d} pass1 rounds {d} pass2 rounds {d}\n", .{ @tagName(f.metric), hex8(one), one.len, trace.pass[0].rounds, trace.pass[1].rounds });
        if (f.digest != hex8(one)) mismatches += 1;
        try checkInvariants(&data, fixture_params, one);
        for ([_]usize{ 8, 36 }) |t| {
            const other = try buildAlloc(&data, fixture_params, t, null);
            defer alloc.free(other);
            try std.testing.expectEqualSlices(u8, one, other);
        }
    }
    try std.testing.expectEqual(@as(usize, 0), mismatches);
}

const small_params: gb.Params = .{ .r = 4, .l_build = 6, .alpha_num = 3, .alpha_den = 2, .min_rows = 1, .seed = 40 };
const frozen_small = hexBytes(
    "1b727572616c2e63616e6f70792e766563746f722d67726170682f310101ec5b009720c71c3874dfbfe17b7af0c37348" ++
        "8c5194ed7993065e9bae1b6c2ad20177dd9e525826c169d8bf56fc0b06856cb04e383e8e83557501d6a928a591ec0a04" ++
        "00060003000200280000000000000002030000002800000012000000080000001900000012000000180000000d000000" ++
        "1600000026000000220000000c000000120000000b0000000d0000000f000000050000001d0000002700000017000000" ++
        "090000001e0000000a0000000300000006000000160000001d0000001c00000022000000050000001600000025000000" ++
        "050000000f000000150000000000000012000000180000001e0000000e00000004000000110000001200000022000000" ++
        "09000000170000001100000013000000020000000e000000ffffffff0200000027000000190000001a00000001000000" ++
        "26000000020000002100000009000000110000001200000008000000100000000300000005000000070000000f000000" ++
        "0300000005000000070000000e00000009000000130000000a000000080000000e000000190000000000000014000000" ++
        "18000000080000000b0000001300000018000000080000000b0000001d0000001f00000005000000070000001c000000" ++
        "01000000050000000600000004000000090000000a000000ffffffff0800000013000000000000001200000000000000" ++
        "12000000080000000c0000001b000000210000000c000000ffffffff1a000000210000000c000000ffffffff06000000" ++
        "160000002200000005000000150000000300000005000000190000000800000000000000040000000900000015000000" ++
        "1e00000019000000ffffffff000000001800000027000000ffffffff1a0000000d0000000f0000001900000006000000" ++
        "0a0000001c000000010000001300000018000000080000000b0000001300000018000000080000000b00000007000000" ++
        "050000000f000000150000000d0000000100000002000000210000000c00000003000000190000001a00000001b1a771" ++
        "1a81a1a734c061f23db8d3263c6e013cbaf51a944e3f6637c88e245ff7",
);

test "b: full frozen bytes of a 40-row graph (squared_l2, 3 dims), equal to the reference" {
    var data = try makeData(.squared_l2, 3, &.{40}, .small_ints, 0x40);
    defer data.deinit();
    const got = try buildAlloc(&data, small_params, 1, null);
    defer alloc.free(got);
    const want = try Ref.build(&data.blob, data.entries, small_params);
    defer alloc.free(want);
    try std.testing.expectEqualSlices(u8, want, got);
    if (!std.mem.eql(u8, &frozen_small, got)) {
        std.debug.print("small graph bytes: {x}\n", .{got});
        return error.FrozenBytesMismatch;
    }
    for ([_]usize{ 8, 36 }) |t| {
        const other = try buildAlloc(&data, small_params, t, null);
        defer alloc.free(other);
        try std.testing.expectEqualSlices(u8, got, other);
    }
}

// ---- d: invariants and edge cases ------------------------------------------------------------

test "d: parts below min_rows have no graph; n = 1; all-equal rows order by ordinal" {
    // min_rows: parts 5, 1, 30, 29 with min_rows 29 -> records for the 30 and the 29 only
    {
        var data = try makeData(.cosine, 8, &.{ 5, 1, 30, 29 }, .uniform, 77);
        defer data.deinit();
        const p: gb.Params = .{ .r = 4, .l_build = 8, .alpha_num = 1, .alpha_den = 1, .min_rows = 29, .seed = 9 };
        const bytes = try buildAlloc(&data, p, 2, null);
        defer alloc.free(bytes);
        const g = try gb.decode(bytes, &data.blob, data.entries, p.min_rows);
        try std.testing.expectEqual(@as(u32, 2), g.graph_parts);
        var it = g.parts();
        try std.testing.expectEqual(data.entries[2].partition, it.next().?.partition);
        try std.testing.expectEqual(data.entries[3].partition, it.next().?.partition);
        try std.testing.expectEqual(gb.header_bytes + 2 * 12 + (30 + 29) * 4 * 4 + 33, bytes.len);
        // every part below min_rows: header and digest only
        const none_p: gb.Params = .{ .r = 4, .l_build = 8, .alpha_num = 1, .alpha_den = 1, .min_rows = 31, .seed = 9 };
        const empty = try buildAlloc(&data, none_p, 3, null);
        defer alloc.free(empty);
        try std.testing.expectEqual(gb.header_bytes + 33, empty.len);
        try std.testing.expectEqual(@as(u32, 0), (try gb.decode(empty, &data.blob, data.entries, 31)).graph_parts);
    }
    // n = 1: entry 0, an empty list
    for (metrics) |metric| {
        var data = try makeData(metric, 5, &.{1}, .uniform, 1);
        defer data.deinit();
        const p: gb.Params = .{ .r = 3, .l_build = 3, .alpha_num = 2, .alpha_den = 1, .min_rows = 1, .seed = 1 };
        const bytes = try buildAlloc(&data, p, 4, null);
        defer alloc.free(bytes);
        const g = try gb.decode(bytes, &data.blob, data.entries, 1);
        var it = g.parts();
        const pg = it.next().?;
        try std.testing.expectEqual(@as(u32, 0), pg.entry);
        try std.testing.expectEqual(@as(usize, 0), pg.degree(0));
        const want = try Ref.build(&data.blob, data.entries, p);
        defer alloc.free(want);
        try std.testing.expectEqualSlices(u8, want, bytes);
    }
    // all-equal rows: every d2 = 0, entry = ordinal 0, each list holds exactly one neighbour
    for (metrics) |metric| {
        const n = 120;
        const dims = 6;
        const flat = try alloc.alloc(f32, n * dims);
        defer alloc.free(flat);
        for (flat, 0..) |*x, i| x.* = @as(f32, @floatFromInt(@as(i32, @intCast(i % dims)) - 2)) * 0.25;
        const rows = try alloc.alloc([]const f32, n);
        defer alloc.free(rows);
        for (rows, 0..) |*r, i| r.* = flat[i * dims ..][0..dims];
        const ranges = [_]q8.PartRange{.{ .first_row = 0, .row_count = n }};
        const input: q8.RawInput = .{ .truth_digest = truthDigestFor(5), .metric = metric, .dims = dims, .parts = &ranges, .vectors = rows };
        const qb = try alloc.alloc(u8, try q8.encodedLen(metric, dims, n, 1));
        defer alloc.free(qb);
        _ = try q8.build(input, qb);
        const blob = try q8.decode(qb);
        const entries = [_]ts.PartEntry{.{ .partition = 0, .first_row = 0, .row_count = n, .merkle_root = @splat(0) }};
        const p: gb.Params = .{ .r = 8, .l_build = 16, .alpha_num = 5, .alpha_den = 4, .min_rows = 1, .seed = 3 };
        const out = try alloc.alloc(u8, try gb.encodedLen(&blob, &entries, p));
        defer alloc.free(out);
        const work = try alloc.alloc(u64, try gb.workLen(&blob, &entries, p, 8));
        defer alloc.free(work);
        _ = try gb.build(&blob, &entries, p, out, work, 8, null);
        const g = try gb.decode(out, &blob, &entries, 1);
        var it = g.parts();
        const pg = it.next().?;
        try std.testing.expectEqual(@as(u32, 0), pg.entry);
        // RobustPrune keeps one of a set of equal rows (the least ordinal); reverse edges add
        // to a list until it exceeds R, then RobustPrune cuts it to one again
        for (0..n) |ii| {
            const i: u32 = @intCast(ii);
            const deg = pg.degree(i);
            try std.testing.expect(deg >= 1 and deg <= p.r);
            for (1..deg) |s| try std.testing.expect(pg.neighbor(i, s - 1) < pg.neighbor(i, s));
        }
        const want = try Ref.build(&blob, &entries, p);
        defer alloc.free(want);
        try std.testing.expectEqualSlices(u8, want, out);
    }
}

test "d: integer helpers: isqrt, half-to-even division, prune compare" {
    var m: Mix = .{ .s = 99 };
    for (0..100_000) |i| {
        const x: u64 = if (i < 1000) i else m.below(1 << 34);
        try std.testing.expectEqual(Ref.isqrtRef(x), gb.isqrt(x));
    }
    for ([_]u64{ (1 << 30) - 1, 1 << 30, (1 << 32) - 1, std.math.maxInt(u64) }) |x| try std.testing.expectEqual(Ref.isqrtRef(@min(x, 1 << 62)), gb.isqrt(@min(x, 1 << 62)));
    // half to even: 5/2 = 2, 7/2 = 4, -5/2 = -2, -7/2 = -4, 1/3 = 0, 2/3 = 1, -1/2 = 0
    const cases = [_][3]i64{ .{ 5, 2, 2 }, .{ 7, 2, 4 }, .{ -5, 2, -2 }, .{ -7, 2, -4 }, .{ 1, 3, 0 }, .{ 2, 3, 1 }, .{ -1, 2, 0 }, .{ -3, 2, -2 }, .{ 0, 7, 0 } };
    for (cases) |c| try std.testing.expectEqual(c[2], gb.divRoundHalfEven(c[0], @intCast(c[1])));
    for (0..100_000) |_| {
        const n: u32 = @intCast(m.range(1, (1 << 32) - 1));
        const s: i64 = @as(i64, @intCast(m.below(1 << 40))) - (1 << 39) + 1;
        try std.testing.expectEqual(Ref.roundDiv(s, n), gb.divRoundHalfEven(s, n));
    }
}

// ---- e: dot augmentation bounds ---------------------------------------------------------------

test "e: D = 65,536 max-magnitude codes: d2 < 2^33, M2 < 2^30, u128 prune compare at alpha_num = 65,535" {
    const dims: u32 = 65_536;
    const n = 4;
    const flat = try alloc.alloc(f32, n * dims);
    defer alloc.free(flat);
    // rows +127, -127, 0 and alternating, all at exponent -7 (codes = x * 2^7)
    for (0..dims) |j| {
        flat[0 * dims + j] = 127.0 / 128.0;
        flat[1 * dims + j] = -127.0 / 128.0;
        flat[2 * dims + j] = 0;
        flat[3 * dims + j] = if (j % 2 == 0) 127.0 / 128.0 else -127.0 / 128.0;
    }
    const rows = try alloc.alloc([]const f32, n);
    defer alloc.free(rows);
    for (rows, 0..) |*r, i| r.* = flat[i * dims ..][0..dims];
    const ranges = [_]q8.PartRange{.{ .first_row = 0, .row_count = n }};
    const qb = try alloc.alloc(u8, try q8.encodedLen(.dot, dims, n, 1));
    defer alloc.free(qb);
    _ = try q8.build(.{ .truth_digest = truthDigestFor(65536), .metric = .dot, .dims = dims, .parts = &ranges, .vectors = rows }, qb);
    const blob = try q8.decode(qb);
    try std.testing.expectEqual(@as(i8, 127), blob.rowCodes(0)[0]);
    try std.testing.expectEqual(@as(i8, -127), blob.rowCodes(1)[0]);
    const entries = [_]ts.PartEntry{.{ .partition = 1, .first_row = 0, .row_count = n, .merkle_root = @splat(0) }};
    const part = entries[0];
    // stated bounds
    const m2: u64 = 127 * 127 * @as(u64, dims);
    try std.testing.expectEqual(@as(u64, 1_057_030_144), m2);
    try std.testing.expect(m2 < 1 << 30);
    const dmax = refDist(&blob, part, 0, 1);
    try std.testing.expectEqual(@as(u64, 254 * 254 * 65_536), dmax);
    try std.testing.expect(dmax < 1 << 33);
    // e of the zero row is isqrt(M2) = 32,512 (< 2^15); d2(row 0, row 2) = M2 + M2
    try std.testing.expectEqual(@as(u64, 32_512), @as(u64, gb.isqrt(m2)));
    try std.testing.expectEqual(2 * m2, refDist(&blob, part, 0, 2));
    const an: u64 = 65_535 * 65_535;
    // the compare needs u128: at the stated bound d2 < 2^33 the product leaves u64 (at this
    // instance's own maximum it is already above 2^63)
    try std.testing.expect(std.math.mul(u64, an, (1 << 33) - 1) == error.Overflow);
    try std.testing.expect(@as(u128, an) * dmax > 1 << 63);
    try std.testing.expect(gb.dominated(65_535, 65_535, (1 << 33) - 1, (1 << 33) - 1));
    try std.testing.expect(!gb.dominated(65_535, 65_534, (1 << 33) - 1, (1 << 33) - 1));
    try std.testing.expect(!gb.dominated(65_535, 1, dmax, dmax));
    try std.testing.expect(gb.dominated(65_535, 65_535, dmax, dmax));
    // exact equality above 2^64: 65,535^2 * x = 65,534^2 * y with x = 2 * 65,534^2, y = 2 * 65,535^2
    const x: u64 = 2 * 65_534 * 65_534;
    const y: u64 = 2 * 65_535 * 65_535;
    try std.testing.expect(y < 1 << 33 and @as(u128, 65_535 * 65_535) * x > std.math.maxInt(u64));
    try std.testing.expect(gb.dominated(65_535, 65_534, x, y));
    try std.testing.expect(!gb.dominated(65_535, 65_534, x + 1, y));
    try std.testing.expect(!gb.dominated(65_535, 65_534, x, y - 1));
    try std.testing.expect(gb.dominated(1, 65_535, 65_535 * 65_535, 1));
    try std.testing.expect(!gb.dominated(1, 65_535, 65_535 * 65_535 + 1, 1));
    try std.testing.expect(gb.dominated(1, 1, 0, 0)); // an equal row is always dropped
    // the full build and the decoder on this part, alpha_num = 65,535
    const p: gb.Params = .{ .r = 3, .l_build = 4, .alpha_num = 65_535, .alpha_den = 1, .min_rows = 1, .seed = 0xFFFF };
    const out = try alloc.alloc(u8, try gb.encodedLen(&blob, &entries, p));
    defer alloc.free(out);
    const work = try alloc.alloc(u64, try gb.workLen(&blob, &entries, p, 2));
    defer alloc.free(work);
    _ = try gb.build(&blob, &entries, p, out, work, 2, null);
    _ = try gb.decode(out, &blob, &entries, 1);
    const want = try Ref.build(&blob, &entries, p);
    defer alloc.free(want);
    try std.testing.expectEqualSlices(u8, want, out);
}

// ---- g: refusals, fuzz, registry --------------------------------------------------------------

fn redigest(b: []u8) void {
    const at = b.len - 33;
    b[at] = 1;
    Sha256.hash(b[0..at], b[at + 1 ..][0..32], .{});
}

fn slotOffset(part_record: usize, r: usize, ord: usize, slot: usize) usize {
    return part_record + 12 + (ord * r + slot) * 4;
}

test "g: typed refusals" {
    var data = try makeData(.squared_l2, 4, &.{ 3, 20 }, .uniform, 0xBAD);
    defer data.deinit();
    const p: gb.Params = .{ .r = 4, .l_build = 6, .alpha_num = 3, .alpha_den = 2, .min_rows = 4, .seed = 12 };
    const good = try buildAlloc(&data, p, 1, null);
    defer alloc.free(good);
    const q = &data.blob;
    const parts = data.entries;
    _ = try gb.decode(good, q, parts, 4);
    const rec = gb.header_bytes; // first (only) part record
    const b = try alloc.dupe(u8, good);
    defer alloc.free(b);
    // framing and length
    try std.testing.expectError(error.Truncated, gb.decode(good[0..0], q, parts, 4));
    try std.testing.expectError(error.Truncated, gb.decode(good[0 .. good.len - 1], q, parts, 4));
    try std.testing.expectError(error.Truncated, gb.decode(good[0..100], q, parts, 4));
    {
        const longer = try alloc.alloc(u8, good.len + 1);
        defer alloc.free(longer);
        @memcpy(longer[0..good.len], good);
        longer[good.len] = 0;
        try std.testing.expectError(error.TrailingByte, gb.decode(longer, q, parts, 4));
    }
    @memcpy(b, good);
    b[0] = 26;
    try std.testing.expectError(error.WrongDomain, gb.decode(b, q, parts, 4));
    @memcpy(b, good);
    b[5] ^= 1;
    try std.testing.expectError(error.WrongDomain, gb.decode(b, q, parts, 4));
    @memcpy(b, good);
    b[28] = 2;
    try std.testing.expectError(error.WrongAlg, gb.decode(b, q, parts, 4));
    // digests
    @memcpy(b, good);
    b[29 + 7] ^= 1;
    try std.testing.expectError(error.WrongTruthDigest, gb.decode(b, q, parts, 4));
    @memcpy(b, good);
    b[29 + 33 + 7] ^= 1;
    try std.testing.expectError(error.WrongQ8Digest, gb.decode(b, q, parts, 4));
    @memcpy(b, good);
    b[29 + 33] = 2;
    try std.testing.expectError(error.WrongAlg, gb.decode(b, q, parts, 4));
    @memcpy(b, good);
    b[b.len - 1] ^= 1;
    try std.testing.expectError(error.BadDigest, gb.decode(b, q, parts, 4));
    @memcpy(b, good);
    b[b.len - 33] = 0;
    try std.testing.expectError(error.WrongAlg, gb.decode(b, q, parts, 4));
    @memcpy(b, good);
    b[rec + 20] ^= 0x10;
    try std.testing.expectError(error.BadDigest, gb.decode(b, q, parts, 4));
    // parameters (R, L_build, alpha, seed) and geometry
    const po = 29 + 66;
    const param_cases = [_]struct { off: usize, val: u16, want: anyerror }{
        .{ .off = po + 2, .val = 3, .want = error.InvalidParams }, // L_build < R
        .{ .off = po + 4, .val = 1, .want = error.InvalidParams }, // alpha_num < alpha_den
        .{ .off = po + 6, .val = 0, .want = error.InvalidParams }, // alpha_den = 0
        .{ .off = po + 0, .val = 0, .want = error.InvalidParams }, // R = 0
    };
    for (param_cases) |c| {
        @memcpy(b, good);
        std.mem.writeInt(u16, b[c.off..][0..2], c.val, .little);
        redigest(b);
        try std.testing.expectError(c.want, gb.decode(b, q, parts, 4));
    }
    @memcpy(b, good);
    @memset(b[po + 8 ..][0..8], 0);
    redigest(b);
    try std.testing.expectError(error.ZeroSeed, gb.decode(b, q, parts, 4));
    @memcpy(b, good);
    b[po + 16] = 3;
    redigest(b);
    try std.testing.expectError(error.UnknownCode, gb.decode(b, q, parts, 4));
    @memcpy(b, good);
    b[po + 16] = 1;
    redigest(b);
    try std.testing.expectError(error.GeometryMismatch, gb.decode(b, q, parts, 4));
    // R changed in the header: the length no longer matches
    @memcpy(b, good);
    std.mem.writeInt(u16, b[po..][0..2], 5, .little);
    redigest(b);
    try std.testing.expectError(error.Truncated, gb.decode(b, q, parts, 4));
    // min_rows of the caller decides which parts have a record
    try std.testing.expectError(error.TrailingByte, gb.decode(good, q, parts, 21));
    try std.testing.expectError(error.Truncated, gb.decode(good, q, parts, 3));
    try std.testing.expectError(error.InvalidParams, gb.decode(good, q, parts, 0));
    // part record head
    @memcpy(b, good);
    std.mem.writeInt(u32, b[rec..][0..4], parts[1].partition + 1, .little);
    redigest(b);
    try std.testing.expectError(error.WrongPartition, gb.decode(b, q, parts, 4));
    @memcpy(b, good);
    std.mem.writeInt(u32, b[rec + 4 ..][0..4], 19, .little);
    redigest(b);
    try std.testing.expectError(error.WrongRowCount, gb.decode(b, q, parts, 4));
    @memcpy(b, good);
    std.mem.writeInt(u32, b[rec + 8 ..][0..4], 20, .little);
    redigest(b);
    try std.testing.expectError(error.OrdinalOutOfRange, gb.decode(b, q, parts, 4));
    // lists: find a node with at least 2 used slots and one unused, or 2 used
    const g = try gb.decode(good, q, parts, 4);
    var it = g.parts();
    const pg = it.next().?;
    var node: u32 = 0;
    while (pg.degree(node) < 2) node += 1;
    const deg = pg.degree(node);
    const r: usize = p.r;
    const s0 = slotOffset(rec, r, node, 0);
    const s1 = slotOffset(rec, r, node, 1);
    @memcpy(b, good);
    std.mem.writeInt(u32, b[s0..][0..4], 20, .little);
    redigest(b);
    try std.testing.expectError(error.OrdinalOutOfRange, gb.decode(b, q, parts, 4));
    @memcpy(b, good);
    std.mem.writeInt(u32, b[s0..][0..4], gb.no_edge - 1, .little);
    redigest(b);
    try std.testing.expectError(error.OrdinalOutOfRange, gb.decode(b, q, parts, 4));
    @memcpy(b, good);
    std.mem.writeInt(u32, b[s0..][0..4], node, .little);
    redigest(b);
    try std.testing.expectError(error.SelfEdge, gb.decode(b, q, parts, 4));
    @memcpy(b, good);
    @memcpy(b[s1..][0..4], b[s0..][0..4]);
    redigest(b);
    try std.testing.expectError(error.DuplicateEdge, gb.decode(b, q, parts, 4));
    @memcpy(b, good);
    @memcpy(b[s1..][0..4], good[s0..][0..4]);
    @memcpy(b[s0..][0..4], good[s1..][0..4]);
    redigest(b);
    try std.testing.expectError(error.UnsortedList, gb.decode(b, q, parts, 4));
    @memcpy(b, good);
    std.mem.writeInt(u32, b[s0..][0..4], gb.no_edge, .little);
    redigest(b);
    try std.testing.expectError(error.SlotAfterEnd, gb.decode(b, q, parts, 4));
    if (deg < r) {
        // a used value after the tail
        @memcpy(b, good);
        const tail = slotOffset(rec, r, node, r - 1);
        @memcpy(b[tail..][0..4], good[s0..][0..4]);
        redigest(b);
        try std.testing.expectError(error.SlotAfterEnd, gb.decode(b, q, parts, 4));
    }
    // checked against another C-Q8 table or part list
    {
        var other = try makeData(.squared_l2, 4, &.{ 3, 20 }, .uniform, 0xBAE);
        defer other.deinit();
        try std.testing.expectError(error.WrongTruthDigest, gb.decode(good, &other.blob, other.entries, 4));
        var moved = try alloc.dupe(ts.PartEntry, parts);
        defer alloc.free(moved);
        moved[1].partition = moved[0].partition;
        try std.testing.expectError(error.PartMismatch, gb.decode(good, q, moved, 4));
        moved[1].partition = parts[1].partition;
        moved[1].first_row = 4;
        try std.testing.expectError(error.PartMismatch, gb.decode(good, q, moved, 4));
        try std.testing.expectError(error.PartMismatch, gb.decode(good, q, parts[0..1], 4));
    }
    // build refusals
    {
        const out = try alloc.alloc(u8, good.len);
        defer alloc.free(out);
        const words = try gb.workLen(q, parts, p, 2);
        const work = try alloc.alloc(u64, words);
        defer alloc.free(work);
        try std.testing.expectError(error.WorkTooSmall, gb.build(q, parts, p, out, work[0 .. words - 1], 2, null));
        try std.testing.expectError(error.Truncated, gb.build(q, parts, p, out[0 .. out.len - 1], work, 2, null));
        try std.testing.expectError(error.InvalidThreadCount, gb.build(q, parts, p, out, work, 0, null));
        var bad = p;
        bad.seed = 0;
        try std.testing.expectError(error.ZeroSeed, gb.build(q, parts, bad, out, work, 2, null));
        bad = p;
        bad.l_build = 3;
        try std.testing.expectError(error.InvalidParams, gb.build(q, parts, bad, out, work, 2, null));
        bad = p;
        bad.min_rows = 0;
        try std.testing.expectError(error.InvalidParams, gb.build(q, parts, bad, out, work, 2, null));
        try std.testing.expectError(error.PartMismatch, gb.build(q, parts[1..], p, out, work, 2, null));
        // the definition's own validation agrees (definition2.zig:168)
        try std.testing.expectEqual(p, gb.paramsFromDefinition(.{ .r = 4, .l_build = 6, .alpha_num = 3, .alpha_den = 2, .min_rows = 4 }, 12));
    }
    // round trip
    const again = try alloc.alloc(u8, good.len);
    defer alloc.free(again);
    try std.testing.expectEqualSlices(u8, good, try g.reencode(again));
}

test "g: seeded decoder fuzz (>= 10^5 inputs) never accepts a changed blob unless it re-encodes" {
    var data = try makeData(.dot, 5, &.{ 2, 24, 17 }, .uniform, 0xF0);
    defer data.deinit();
    const p: gb.Params = .{ .r = 4, .l_build = 8, .alpha_num = 7, .alpha_den = 5, .min_rows = 3, .seed = 0xF022 };
    const good = try buildAlloc(&data, p, 1, null);
    defer alloc.free(good);
    const b = try alloc.alloc(u8, good.len + 8);
    defer alloc.free(b);
    const again = try alloc.alloc(u8, good.len);
    defer alloc.free(again);
    var prng = std.Random.DefaultPrng.init(0xF0F0_2211);
    const rnd = prng.random();
    var total: usize = 0;
    var accepted: usize = 0;
    var mutated_ok: usize = 0;
    while (total < 120_000) : (total += 1) {
        @memcpy(b[0..good.len], good);
        var len = good.len;
        const mode = rnd.uintLessThan(u8, 6);
        switch (mode) {
            0 => b[rnd.uintLessThan(usize, len)] ^= @as(u8, 1) << rnd.int(u3), // flip, no re-digest
            1 => len = rnd.uintLessThan(usize, len), // truncate
            2 => {
                const extra = rnd.uintAtMost(usize, 8);
                rnd.bytes(b[len..][0..extra]);
                len += extra;
            },
            3, 4 => { // body slot rewrite with a fresh digest
                const body = gb.header_bytes + rnd.uintLessThan(usize, len - gb.header_bytes - 33);
                const at = body - (body - gb.header_bytes) % 4;
                const v: u32 = switch (rnd.uintLessThan(u8, 4)) {
                    0 => gb.no_edge,
                    1 => rnd.uintLessThan(u32, 30),
                    2 => std.mem.readInt(u32, good[gb.header_bytes + 4 * rnd.uintLessThan(usize, (len - gb.header_bytes - 33) / 4) ..][0..4], .little),
                    else => rnd.int(u32),
                };
                std.mem.writeInt(u32, b[at..][0..4], v, .little);
                redigest(b[0..len]);
            },
            else => { // header byte with a fresh digest
                b[rnd.uintLessThan(usize, gb.header_bytes)] = rnd.int(u8);
                redigest(b[0..len]);
            },
        }
        const changed = len != good.len or !std.mem.eql(u8, b[0..len], good);
        if (gb.decode(b[0..len], &data.blob, data.entries, p.min_rows)) |g| {
            accepted += 1;
            try std.testing.expectEqualSlices(u8, b[0..len], try g.reencode(again));
            if (changed) {
                // only a rewrite to an equal value or a still-valid list may pass
                try std.testing.expect(mode == 3 or mode == 4 or mode == 5);
                mutated_ok += 1;
            }
        } else |_| {}
    }
    std.debug.print("decoder fuzz: {d} inputs, {d} accepted ({d} changed but canonical)\n", .{ total, accepted, mutated_ok });
    try std.testing.expect(total >= 100_000);
    try std.testing.expect(accepted > 0);
}

test "g: registry: canopy.vector-graph accepted, defined in graph_build.zig, declarations verified" {
    const row = vf.find("canopy.vector-graph") orelse return error.MissingFormat;
    try std.testing.expectEqualStrings(gb.domain, row.domain.?);
    try std.testing.expectEqual(gb.alg_sha256, row.alg_id.?);
    try std.testing.expectEqual(@as(u32, 1), row.version);
    try std.testing.expect(row.status == .accepted and row.area == .canopy and row.kind == .digest);
    try std.testing.expectEqualStrings("src/modalities/canopy/vector/graph_build.zig", row.file);
    try std.testing.expect(std.mem.startsWith(u8, row.source, row.file));
    try std.testing.expectEqualStrings("canopy.vector-graph", vf.byDomain(gb.domain).?.key);
    var needle: [96]u8 = undefined;
    const text = try std.fmt.bufPrint(&needle, "pub const domain = \"{s}\";", .{row.domain.?});
    try std.testing.expect(std.mem.indexOf(u8, own_source, text) != null);
    const alg = try std.fmt.bufPrint(&needle, "pub const alg_sha256: u8 = {d};", .{row.alg_id.?});
    try std.testing.expect(std.mem.indexOf(u8, own_source, alg) != null);
    // geometry codes are the C-Q8 metric codes
    try std.testing.expectEqual(@as(u8, 0), @intFromEnum(q8.Metric.dot));
    try std.testing.expectEqual(@as(u8, 1), @intFromEnum(q8.Metric.cosine));
    try std.testing.expectEqual(@as(u8, 2), @intFromEnum(q8.Metric.squared_l2));
    // no FMA and no float on the build path
    try std.testing.expect(std.mem.indexOf(u8, own_source, "@mulAdd") == null);
    try std.testing.expect(std.mem.indexOf(u8, own_source, "f64") == null);
    try std.testing.expect(std.mem.indexOf(u8, own_source, "f32") == null);
}

// ---- f: bench datum (opt-in) -------------------------------------------------------------------

fn envSet(name: []const u8) bool {
    const text = std.testing.environ.getAlloc(alloc, name) catch return false;
    defer alloc.free(text);
    return std.mem.eql(u8, text, "1");
}

test "f: datum: 100,000 x 1,024 cosine seeded part at 16 threads (RURAL_CANOPY_GRAPH_BENCH=1)" {
    if (!envSet("RURAL_CANOPY_GRAPH_BENCH")) return;
    const n: u32 = 100_000;
    const dims: u32 = 1024;
    const threads: usize = 16;
    const big = std.heap.page_allocator;
    // clustered unit-free rows: 256 seeded centres + noise (cosine normalises them)
    var m: Mix = .{ .s = 0x100_000_1024 };
    const centres = try big.alloc(f32, 256 * dims);
    defer big.free(centres);
    for (centres) |*c| c.* = m.unit();
    const flat = try big.alloc(f32, @as(usize, n) * dims);
    defer big.free(flat);
    for (0..n) |i| {
        const c = centres[m.below(256) * dims ..][0..dims];
        for (flat[i * dims ..][0..dims], c) |*x, cv| x.* = cv + m.unit() * 0.5;
    }
    const rows = try big.alloc([]const f32, n);
    defer big.free(rows);
    for (rows, 0..) |*r, i| r.* = flat[i * dims ..][0..dims];
    const ranges = [_]q8.PartRange{.{ .first_row = 0, .row_count = n }};
    const qb = try big.alloc(u8, try q8.encodedLen(.cosine, dims, n, 1));
    defer big.free(qb);
    _ = try q8.buildParallel(.{ .truth_digest = truthDigestFor(1024), .metric = .cosine, .dims = dims, .parts = &ranges, .vectors = rows }, qb, threads);
    const blob = try q8.decode(qb);
    const entries = [_]ts.PartEntry{.{ .partition = 0, .first_row = 0, .row_count = n, .merkle_root = @splat(0) }};
    const p: gb.Params = .{ .r = 32, .l_build = 64, .alpha_num = 6, .alpha_den = 5, .min_rows = 1, .seed = 0x5EED };
    const out = try big.alloc(u8, try gb.encodedLen(&blob, &entries, p));
    defer big.free(out);
    const work = try big.alloc(u64, try gb.workLen(&blob, &entries, p, threads));
    defer big.free(work);
    var trace: gb.Trace = .{};
    const io = std.testing.io;
    const t0 = std.Io.Clock.Timestamp.now(io, .awake);
    _ = try gb.build(&blob, &entries, p, out, work, threads, &trace);
    const ns = t0.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds;
    const secs = @as(f64, @floatFromInt(ns)) / 1e9;
    std.debug.print("BENCH canopy-graph-build n={d} dims={d} cosine R={d} L_build={d} alpha={d}/{d} threads={d} kernels=\"{s}\" wall_s={d:.1} digest={x:0>16}\n", .{ n, dims, p.r, p.l_build, p.alpha_num, p.alpha_den, threads, rural.canopy_vector_kernels.report, secs, hex8(out) });
    std.debug.print("TRACE entry_dists={d}\n", .{trace.entry_dists});
    for (trace.pass, 0..) |pt, i| {
        const pts = @as(f64, @floatFromInt(@max(1, pt.points)));
        std.debug.print("TRACE pass{d} rounds={d} points={d} max_round={d} expansions/pt={d:.1} max_visited={d} search_dists/pt={d:.1} prune_dists/pt={d:.1} reverse_targets={d} reverse_pruned={d} reverse_dists/pt={d:.1}\n", .{
            i + 1,                                        pt.rounds,         pt.points,                                       pt.max_round,
            @as(f64, @floatFromInt(pt.expansions)) / pts, pt.max_visited,    @as(f64, @floatFromInt(pt.search_dists)) / pts,  @as(f64, @floatFromInt(pt.prune_dists)) / pts,
            pt.reverse_targets,                           pt.reverse_pruned, @as(f64, @floatFromInt(pt.reverse_dists)) / pts,
        });
    }
}
