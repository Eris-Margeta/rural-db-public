//! Threaded part-root seal for the vector truth segment.
//! `computePartRootThreaded` computes `vector_merkle.leafHash` per row on a std.Thread pool over
//! contiguous row ranges, then `vector_merkle.rootOfLeaves` in canonical order. The result and the
//! error equal `truth_segment.computePartRoot` (leaves are independent; every worker runs the same
//! per-row checks in the same order, the failure at the lowest row wins).
//! Fallback (DATASAFE P2): on a failed leaf-buffer allocation, one thread, or too few rows, the
//! serial `computePartRoot` runs; a failed thread spawn runs that row range on the calling thread.
//! No format change (P3). Imports vector_merkle.zig and truth_segment.zig, edits neither.
const std = @import("std");
const vm = @import("../../../query/vector_merkle.zig");
const ts = @import("truth_segment.zig");

pub const max_threads: usize = 64;
/// Below this many rows the serial path is used (a thread costs more than the rows save).
pub const min_rows_threaded: usize = 64;

const Failure = struct { row: usize, err: ts.Error };

const Range = struct {
    space_id: ts.SpaceId,
    rows: []const ts.Row,
    leaves: []vm.Hash,
    begin: usize,
    end: usize,
    failure: ?Failure = null,

    fn run(self: *Range) void {
        var i = self.begin;
        while (i < self.end) : (i += 1) {
            self.leaves[i] = checkedLeaf(self.space_id, self.rows, i) catch |err| {
                self.failure = .{ .row = i, .err = err };
                return;
            };
        }
    }
};

fn validId(id: []const u8) bool {
    return id.len >= 1 and id.len <= vm.max_id_bytes and std.unicode.utf8ValidateSlice(id);
}

/// The per-row body of `computePartRoot`, row for row.
fn checkedLeaf(space_id: ts.SpaceId, rows: []const ts.Row, i: usize) ts.Error!vm.Hash {
    const r = rows[i];
    if (!validId(r.id)) return error.InvalidId;
    if (r.revision == 0) return error.InvalidRevision;
    if (r.vector.len == 0 or r.vector.len > ts.max_dims) return error.InvalidDims;
    if (i > 0) switch (std.mem.order(u8, rows[i - 1].id, r.id)) {
        .lt => {},
        .eq => return error.DuplicateId,
        .gt => return error.UnsortedRows,
    };
    return vm.leafHash(space_id, .{ .id = r.id, .revision = r.revision, .vector = r.vector }) catch |err| switch (err) {
        error.InvalidInput => return error.NonFinite,
        error.DuplicateId => return error.DuplicateId,
        error.UnsortedInput => return error.UnsortedRows,
    };
}

/// Same value and same error as `truth_segment.computePartRoot(space_id, rows)`, using up to
/// `threads` threads (0 is treated as 1).
pub fn computePartRootThreaded(space_id: ts.SpaceId, rows: []const ts.Row, threads: usize) ts.Error!ts.MerkleRoot {
    if (space_id[0] != ts.alg_sha256) return error.WrongAlg;
    if (rows.len > std.math.maxInt(u32)) return error.NonCanonical;
    const want = @min(@max(threads, 1), max_threads, @max(rows.len / min_rows_threaded, 1));
    if (want <= 1) return ts.computePartRoot(space_id, rows);
    const alloc = std.heap.page_allocator;
    const leaves = alloc.alloc(vm.Hash, rows.len) catch return ts.computePartRoot(space_id, rows);
    defer alloc.free(leaves);

    var ranges: [max_threads]Range = undefined;
    var handles: [max_threads]?std.Thread = @splat(null);
    const per = rows.len / want;
    const extra = rows.len % want;
    var at: usize = 0;
    for (0..want) |t| {
        const n = per + @intFromBool(t < extra);
        ranges[t] = .{ .space_id = space_id, .rows = rows, .leaves = leaves, .begin = at, .end = at + n };
        at += n;
    }
    for (1..want) |t| handles[t] = std.Thread.spawn(.{}, Range.run, .{&ranges[t]}) catch null;
    ranges[0].run();
    for (1..want) |t| {
        if (handles[t]) |h| h.join() else ranges[t].run();
    }
    var first: ?Failure = null;
    for (ranges[0..want]) |r| if (r.failure) |f| {
        if (first == null or f.row < first.?.row) first = f;
    };
    if (first) |f| return f.err;
    return vm.publish(vm.rootOfLeaves(leaves));
}

// ---- inline tests ----

const test_space: ts.SpaceId = blk: {
    var s: ts.SpaceId = @splat(0x5a);
    s[0] = ts.alg_sha256;
    break :blk s;
};

const Fixture = struct {
    rows: []ts.Row,
    ids: [][12]u8,
    vecs: []f32,
    dims: usize,

    fn init(a: std.mem.Allocator, n: usize, dims: usize) !Fixture {
        const rows = try a.alloc(ts.Row, n);
        const ids = try a.alloc([12]u8, n);
        const vecs = try a.alloc(f32, n * dims);
        var prng = std.Random.DefaultPrng.init(n *% 2654435761 +% dims);
        const rnd = prng.random();
        for (vecs) |*v| v.* = rnd.float(f32) * 2 - 1;
        for (rows, 0..) |*r, i| {
            _ = std.fmt.bufPrint(&ids[i], "id{d:0>10}", .{i}) catch unreachable;
            r.* = .{ .partition = 0, .id = &ids[i], .revision = 1 + (i % 7), .vector = vecs[i * dims ..][0..dims] };
        }
        return .{ .rows = rows, .ids = ids, .vecs = vecs, .dims = dims };
    }

    fn deinit(self: Fixture, a: std.mem.Allocator) void {
        a.free(self.rows);
        a.free(self.ids);
        a.free(self.vecs);
    }
};

fn expectSameRoot(rows: []const ts.Row, threads: usize) !void {
    const want = try ts.computePartRoot(test_space, rows);
    const got = try computePartRootThreaded(test_space, rows, threads);
    try std.testing.expectEqualSlices(u8, &want, &got);
}

test "merkle_threads: equals computePartRoot for 0, 1, 2, odd, 2^k +-1 rows, threads 1..16" {
    const a = std.testing.allocator;
    var counts: [64]usize = undefined;
    var nc: usize = 0;
    for ([_]usize{ 0, 1, 2, 3, 5, 7, 63, 64, 65, 100, 127, 129, 255, 257, 1000, 1023, 1025 }) |c| {
        counts[nc] = c;
        nc += 1;
    }
    for (counts[0..nc]) |n| {
        const f = try Fixture.init(a, n, 8);
        defer f.deinit(a);
        for (1..17) |t| try expectSameRoot(f.rows, t);
    }
    const f = try Fixture.init(a, 4097, 4);
    defer f.deinit(a);
    for ([_]usize{ 0, 1, 2, 3, 7, 16, 17, 64 }) |t| try expectSameRoot(f.rows, t);
    try expectSameRoot(f.rows[0..4095], 16);
    try expectSameRoot(f.rows[0..4096], 16);
}

test "merkle_threads: 100,000 rows equal computePartRoot, threads 1..16" {
    const a = std.testing.allocator;
    const f = try Fixture.init(a, 100_000, 4);
    defer f.deinit(a);
    const want = try ts.computePartRoot(test_space, f.rows);
    for (1..17) |t| {
        const got = try computePartRootThreaded(test_space, f.rows, t);
        try std.testing.expectEqualSlices(u8, &want, &got);
    }
}

test "merkle_threads: same errors as computePartRoot" {
    const a = std.testing.allocator;
    var f = try Fixture.init(a, 1000, 4);
    defer f.deinit(a);
    var bad_space = test_space;
    bad_space[0] = 2;
    try std.testing.expectError(error.WrongAlg, computePartRootThreaded(bad_space, f.rows, 4));
    // each fault at several rows, with a second (later) fault of another kind: lowest row wins
    const rows = f.rows;
    for ([_]usize{ 0, 1, 499, 500, 998, 999 }) |at| {
        const keep = rows[at];
        const nan = [_]f32{ std.math.nan(f32), 0, 0, 0 };
        rows[at].vector = &nan;
        try std.testing.expectEqual(ts.computePartRoot(test_space, rows), computePartRootThreaded(test_space, rows, 8));
        rows[at] = keep;
        rows[at].revision = 0;
        try std.testing.expectEqual(ts.computePartRoot(test_space, rows), computePartRootThreaded(test_space, rows, 8));
        rows[at] = keep;
        rows[at].vector = rows[at].vector[0..0];
        try std.testing.expectEqual(ts.computePartRoot(test_space, rows), computePartRootThreaded(test_space, rows, 8));
        rows[at] = keep;
        if (at > 0) {
            const prev = rows[at - 1];
            rows[at - 1] = rows[at];
            rows[at] = prev;
            try std.testing.expectEqual(ts.computePartRoot(test_space, rows), computePartRootThreaded(test_space, rows, 8));
            rows[at] = rows[at - 1];
            rows[at - 1] = prev;
            try std.testing.expectEqual(ts.computePartRoot(test_space, rows), computePartRootThreaded(test_space, rows, 8));
            rows[at] = keep;
        }
    }
    // two faults: the lower row decides
    const k1 = rows[700];
    const k2 = rows[300];
    rows[700].revision = 0;
    rows[300].id = "";
    try std.testing.expectEqual(ts.computePartRoot(test_space, rows), computePartRootThreaded(test_space, rows, 16));
    rows[700] = k1;
    rows[300] = k2;
    try expectSameRoot(rows, 16);
}
