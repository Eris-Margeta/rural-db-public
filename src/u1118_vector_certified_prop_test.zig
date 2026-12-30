const std = @import("std");
const search = @import("query/vector_search_certified.zig");
const Interval = @import("query/vector_certified.zig").Interval;
const Exact = @import("query/vector_exact_acc.zig").Exact;
const Metric = @import("query/vector_space.zig").Metric;

const seed: u64 = 0x1118_5645_4354_4f52;
const max_dims = 64;
const max_rows = 300;
const denormal: f32 = @bitCast(@as(u32, 1));
const untouched: search.Hit = .{ .row = std.math.maxInt(u32), .label = -123.5, .position = .at_midpoint };

const Buffers = struct {
    q_codes: [max_dims]i8 = undefined,
    row_codes: [max_dims]i8 = undefined,
    intervals: [max_rows]Interval = undefined,
    sources: [max_rows]search.Source = undefined,
    order: [max_rows]u32 = undefined,
    ordered: [max_rows]Interval = undefined,
    flags: [max_rows]bool = undefined,
    exact: [max_rows]Exact = undefined,

    fn work(self: *Buffers) search.Work {
        return .{
            .q_codes = &self.q_codes,
            .row_codes = &self.row_codes,
            .intervals = &self.intervals,
            .source = &self.sources,
            .order = &self.order,
            .ordered = &self.ordered,
            .flags = &self.flags,
            .exact = &self.exact,
        };
    }
};

const Reference = struct {
    id: []const u8,
    dot: f64 = 0,
    norm: f64 = 0,
    squared_l2: f64 = 0,

    fn score(q: []const f32, row: search.Row) Reference {
        var result: Reference = .{ .id = row.id };
        for (q, row.vector) |q32, v32| {
            const a: f64 = q32;
            const b: f64 = v32;
            result.dot += a * b;
            result.norm += b * b;
            result.squared_l2 += (a - b) * (a - b);
        }
        return result;
    }

    fn before(metric: Metric, a: Reference, b: Reference) bool {
        const order = switch (metric) {
            .dot => std.math.order(b.dot, a.dot),
            .squared_l2 => std.math.order(a.squared_l2, b.squared_l2),
            .cosine => cosineOrder(a, b),
        };
        return switch (order) {
            .lt => true,
            .gt => false,
            .eq => std.mem.lessThan(u8, a.id, b.id),
        };
    }

    fn cosineOrder(a: Reference, b: Reference) std.math.Order {
        const a_sign = std.math.order(a.dot, 0);
        const b_sign = std.math.order(b.dot, 0);
        if (a_sign != b_sign) return std.math.order(b.dot, a.dot);
        // The query norm is common. Cross-multiply squared magnitudes so equal
        // cosines stay equal without independently rounding two square roots.
        const a_cross = a.dot * a.dot * b.norm;
        const b_cross = b.dot * b.dot * a.norm;
        return if (a_sign == .lt) std.math.order(a_cross, b_cross) else std.math.order(b_cross, a_cross);
    }
};

fn randomVector(random: std.Random, values: []f32, scale: f32) void {
    for (values) |*value| {
        const coefficient = random.intRangeAtMost(i8, -8, 8);
        value.* = if (coefficient == 0 and random.boolean()) -0.0 else @as(f32, @floatFromInt(coefficient)) * scale;
    }
    // Keep these inputs admissible for cosine. The refusal table covers zero norms.
    for (values) |value| if (value != 0) return;
    values[0] = scale;
}

fn certify(metric: Metric, q: []const f32, rows: []const search.Row, shuffled: []const search.Row, k: usize, want: []const Reference, buffers: *Buffers) !void {
    const search_metric: search.Metric = switch (metric) {
        .dot => .dot,
        .cosine => .cosine,
        .squared_l2 => .squared_l2,
    };
    var first_result: search.Result = undefined;
    var first_hits: [max_rows]search.Hit = undefined;
    for (0..4) |run| {
        errdefer std.debug.print("metric={s} k={d} run={d} (run 3 uses shuffled rows)\n", .{ @tagName(metric), k, run });
        const input = if (run == 3) shuffled else rows;
        var hits = [_]search.Hit{untouched} ** (max_rows + 1);
        const result = try search.search(search_metric, q, input, k, .{}, buffers.work(), if (k > rows.len) hits[0..rows.len] else &hits);
        try std.testing.expect(result.complete);
        try std.testing.expectEqual(want.len, result.count);
        if (run == 0) {
            first_result = result;
            @memcpy(first_hits[0..want.len], hits[0..want.len]);
        } else {
            try std.testing.expectEqual(first_result, result);
        }
        for (hits[0..want.len], want, 0..) |hit, expected, rank| {
            errdefer std.debug.print("rank={d}\n", .{rank});
            try std.testing.expect(hit.row < input.len);
            try std.testing.expectEqualStrings(expected.id, input[hit.row].id);
            try std.testing.expectEqual(@as(u64, @bitCast(first_hits[rank].label)), @as(u64, @bitCast(hit.label)));
            try std.testing.expectEqual(first_hits[rank].position, hit.position);
        }
        for (hits[want.len..]) |hit| try std.testing.expectEqual(untouched, hit);
    }
}

test "certified vector top-k matches brute force across repeats and shuffles" {
    var prng = std.Random.DefaultPrng.init(seed);
    const random = prng.random();
    var buffers: Buffers = .{};
    var dimensions: [max_dims]usize = undefined;
    for (&dimensions, 1..) |*dims, d| dims.* = d;
    random.shuffle(usize, &dimensions);
    for (dimensions, 0..) |dims, case| {
        const n = switch (case) {
            0 => 0,
            1 => max_rows,
            2 => 1,
            else => random.intRangeAtMost(usize, 2, max_rows),
        };
        const k = switch (case % 4) {
            0 => n + 1,
            1 => @max(n, 1),
            2 => 1,
            else => random.intRangeAtMost(usize, 1, n),
        };
        errdefer std.debug.print("vector property seed=0x{x} case={d} dims={d} rows={d}\n", .{ seed, case, dims, n });

        // A shared power-of-two scale keeps all sums and cosine cross products
        // exact in f64 for these small coefficients, including at subnormal f32 scales.
        const scales = [_]f32{ 0.125, denormal, 0x1p100, 0x1p-25 };
        const scale = scales[case / 4 % scales.len];
        var query: [max_dims]f32 = undefined;
        const q = query[0..dims];
        randomVector(random, q, scale);
        var vectors: [max_rows][max_dims]f32 = undefined;
        var ids: [max_rows][3]u8 = undefined;
        var rows: [max_rows]search.Row = undefined;
        for (rows[0..n], 0..) |*row, i| {
            const values = vectors[i][0..dims];
            if (i % 4 == 1) {
                @memcpy(values, vectors[i - 1][0..dims]);
            } else if (i % 4 == 2) {
                for (values, vectors[i - 1][0..dims]) |*value, previous| value.* = 2 * previous;
            } else {
                randomVector(random, values, scale);
            }
            const id = try std.fmt.bufPrint(&ids[i], "{d:0>3}", .{n - i});
            row.* = .{ .id = id, .vector = values };
        }
        var shuffled: [max_rows]search.Row = undefined;
        @memcpy(shuffled[0..n], rows[0..n]);
        random.shuffle(search.Row, shuffled[0..n]);
        for (std.enums.values(Metric)) |metric| {
            var ranked: [max_rows]Reference = undefined;
            for (ranked[0..n], rows[0..n]) |*entry, row| entry.* = Reference.score(q, row);
            std.mem.sort(Reference, ranked[0..n], metric, Reference.before);
            try certify(metric, q, rows[0..n], shuffled[0..n], k, ranked[0..@min(k, n)], &buffers);
        }
    }
}

test "certified vector top-k preserves differences below f64 precision" {
    const q = [_]f32{ 1, denormal };
    const rows = [_]search.Row{
        .{ .id = "a", .vector = &.{ 1, -0.0 } },
        .{ .id = "z", .vector = &q },
    };
    const shuffled = [_]search.Row{ rows[1], rows[0] };
    // The added square strictly increases dot, the identical row has zero
    // distance, and only the identical row has cosine exactly one.
    const want = [_]Reference{.{ .id = "z" }};
    var buffers: Buffers = .{};
    for (std.enums.values(Metric)) |metric| try certify(metric, &q, &rows, &shuffled, 1, &want, &buffers);
}

test "certified vector search refuses invalid input without touching hits" {
    const valid = search.Row{ .id = "valid", .vector = &.{ 1, 2 } };
    const other = search.Row{ .id = "other", .vector = &.{ -1, 2 } };
    const nan = std.math.nan(f32);
    const inf = std.math.inf(f32);
    const Case = struct {
        name: []const u8,
        err: search.Error,
        metric: search.Metric = .dot,
        q: []const f32 = &.{ 1, 2 },
        rows: []const search.Row = &.{ valid, other },
        k: usize = 2,
        hit_len: usize = 3,
    };
    const cases = [_]Case{
        .{ .name = "zero k", .err = error.InvalidInput, .k = 0 },
        .{ .name = "zero k with no rows", .err = error.InvalidInput, .k = 0, .rows = &.{} },
        .{ .name = "empty query", .err = error.InvalidInput, .q = &.{} },
        .{ .name = "NaN query", .err = error.NonFiniteInput, .q = &.{ 0, nan } },
        .{ .name = "infinite query with no rows", .err = error.NonFiniteInput, .q = &.{ inf, 0 }, .rows = &.{} },
        .{ .name = "zero-norm query", .err = error.ZeroNorm, .q = &.{ 0, -0.0 }, .metric = .cosine },
        .{ .name = "NaN row", .err = error.NonFiniteInput, .rows = &.{ valid, .{ .id = "bad", .vector = &.{ 0, nan } } } },
        .{ .name = "infinite row outside requested prefix", .err = error.NonFiniteInput, .k = 1, .rows = &.{ valid, .{ .id = "bad", .vector = &.{ -inf, 0 } } } },
        .{ .name = "zero-norm row", .err = error.ZeroNorm, .metric = .cosine, .rows = &.{ valid, .{ .id = "bad", .vector = &.{ -0.0, 0 } } } },
        .{ .name = "dimension mismatch", .err = error.DimensionMismatch, .rows = &.{ valid, .{ .id = "bad", .vector = &.{1} } } },
        .{ .name = "duplicate id", .err = error.InvalidCandidate, .rows = &.{ valid, .{ .id = valid.id, .vector = other.vector } } },
        .{ .name = "invalid UTF-8 id", .err = error.InvalidCandidate, .rows = &.{ valid, .{ .id = "\xff", .vector = other.vector } } },
        .{ .name = "short hits buffer", .err = error.InvalidInput, .hit_len = 1 },
        .{ .name = "short hits buffer with k greater than rows", .err = error.InvalidInput, .k = 3, .hit_len = 1 },
    };
    var buffers: Buffers = .{};
    for (cases) |case| {
        errdefer std.debug.print("refusal case: {s}\n", .{case.name});
        var hits = [_]search.Hit{untouched} ** 3;
        try std.testing.expectError(case.err, search.search(case.metric, case.q, case.rows, case.k, .{}, buffers.work(), hits[0..case.hit_len]));
        for (hits) |hit| try std.testing.expectEqual(untouched, hit);
    }
}
