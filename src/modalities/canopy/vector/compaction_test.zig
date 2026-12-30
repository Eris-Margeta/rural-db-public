//! Canopy CV-12, sitting 1 tests: the choice and the merge of compaction.zig against slow, plain
//! references over seeded sets, the answers of a store before and after, planted wrong rules, and
//! every refusal by name. All seeds are fixed; no clock, no files.
//! Runs under `zig build test -Dcase=inline-all` (src/inline_all_test.zig).
const std = @import("std");
const cp = @import("compaction.zig");
const ts = @import("truth_segment.zig");
const testing = std.testing;
const Allocator = std.mem.Allocator;

const seeds = 1000;
const id_pool = [_][]const u8{ "a", "aa", "ab", "b", "b\x00", "c", "\u{10d}", "d", "e", "f", "g", "h" };

/// The segments of one manifest, ascending, and the run to merge.
const World = struct { sources: []cp.Source, span: cp.Span };

fn rowLess(_: void, x: cp.RowKey, y: cp.RowKey) bool {
    if (x.partition != y.partition) return x.partition < y.partition;
    return std.mem.order(u8, x.id, y.id) == .lt;
}
fn tombLess(_: void, x: cp.Tombstone, y: cp.Tombstone) bool {
    return std.mem.order(u8, x.id, y.id) == .lt;
}

fn makeWorld(a: Allocator, r: std.Random) !World {
    const n = r.intRangeAtMost(usize, 1, 9);
    const sources = try a.alloc(cp.Source, n);
    var last = [_]u64{0} ** id_pool.len;
    var seq: u64 = 0;
    for (sources) |*s| {
        var rows: std.ArrayList(cp.RowKey) = .empty;
        var tombs: std.ArrayList(cp.Tombstone) = .empty;
        const must = r.uintLessThan(usize, id_pool.len); // section 5.1: at least one row
        for (id_pool, 0..) |id, i| {
            const what = r.uintLessThan(u32, 10);
            if (i != must and what < 5) continue;
            last[i] += r.intRangeAtMost(u64, 1, 3);
            if (i == must or what < 8) {
                try rows.append(a, .{ .partition = r.uintLessThan(u32, 5), .id = id, .revision = last[i] });
            } else try tombs.append(a, .{ .id = id, .revision = last[i] });
        }
        std.mem.sort(cp.RowKey, rows.items, {}, rowLess);
        std.mem.sort(cp.Tombstone, tombs.items, {}, tombLess);
        const lo = seq + r.intRangeAtMost(u64, 1, 3);
        seq = lo + r.uintLessThan(u64, 4);
        s.* = .{ .seq_lo = lo, .seq_hi = seq, .rows = rows.items, .tombstones = tombs.items };
    }
    const first = r.uintLessThan(usize, n);
    const end = r.intRangeLessThan(usize, first, n);
    return .{ .sources = sources, .span = .{ .seq_lo = sources[first].seq_lo, .seq_hi = sources[end].seq_hi } };
}

fn inSpan(s: cp.Source, span: cp.Span) bool {
    return s.seq_lo >= span.seq_lo and s.seq_lo <= span.seq_hi;
}

const Entry = struct { id: []const u8, revision: u64, partition: ?u32, seq_lo: u64, row: u32, inside: bool };

fn allEntries(a: Allocator, sources: []const cp.Source, span: cp.Span) ![]Entry {
    var out: std.ArrayList(Entry) = .empty;
    for (sources) |s| {
        for (s.rows, 0..) |x, i| try out.append(a, .{ .id = x.id, .revision = x.revision, .partition = x.partition, .seq_lo = s.seq_lo, .row = @intCast(i), .inside = inSpan(s, span) });
        for (s.tombstones) |x| try out.append(a, .{ .id = x.id, .revision = x.revision, .partition = null, .seq_lo = s.seq_lo, .row = 0, .inside = inSpan(s, span) });
    }
    return out.items;
}

/// The right rules and the wrong ones the tests must catch.
const Rule = enum { right, settle_despite_outside, settle_despite_older, keep_lower_revision };

const Result = struct { rows: []cp.MergedRow, tombstones: []cp.Tombstone };

/// Slow, plain merge: every entry against every other one.
fn reference(a: Allocator, w: World, rule: Rule) !Result {
    const all = try allEntries(a, w.sources, w.span);
    var rows: std.ArrayList(cp.MergedRow) = .empty;
    var tombs: std.ArrayList(cp.Tombstone) = .empty;
    for (all) |e| {
        if (!e.inside) continue;
        var beaten_inside = false;
        var beaten_outside = false;
        var held_older = false;
        var held_newer = false;
        for (all) |o| {
            if (!std.mem.eql(u8, o.id, e.id)) continue;
            if (o.inside) {
                const beats = if (rule == .keep_lower_revision) o.revision < e.revision else o.revision > e.revision;
                if (beats) beaten_inside = true;
            } else {
                if (o.revision > e.revision) beaten_outside = true;
                if (o.seq_lo < e.seq_lo) held_older = true else held_newer = true;
            }
        }
        if (beaten_inside) continue;
        if (e.partition) |p| {
            if (!beaten_outside) try rows.append(a, .{ .partition = p, .id = e.id, .revision = e.revision, .seq_lo = e.seq_lo, .row = e.row });
        } else {
            const keep = switch (rule) {
                .settle_despite_outside => false,
                .settle_despite_older => held_newer,
                else => held_older or held_newer,
            };
            if (keep) try tombs.append(a, .{ .id = e.id, .revision = e.revision });
        }
    }
    // Exchange until nothing moves.
    var moved = true;
    while (moved) {
        moved = false;
        if (rows.items.len > 1) for (rows.items[1..], 0..) |x, i| {
            const y = rows.items[i];
            if (rowLess({}, .{ .partition = x.partition, .id = x.id, .revision = 1 }, .{ .partition = y.partition, .id = y.id, .revision = 1 })) {
                std.mem.swap(cp.MergedRow, &rows.items[i], &rows.items[i + 1]);
                moved = true;
            }
        };
        if (tombs.items.len > 1) for (tombs.items[1..], 0..) |x, i| {
            if (tombLess({}, x, tombs.items[i])) {
                std.mem.swap(cp.Tombstone, &tombs.items[i], &tombs.items[i + 1]);
                moved = true;
            }
        };
    }
    return .{ .rows = rows.items, .tombstones = tombs.items };
}

fn same(x: Result, y: Result) bool {
    if (x.rows.len != y.rows.len or x.tombstones.len != y.tombstones.len) return false;
    for (x.rows, y.rows) |p, q| {
        if (p.partition != q.partition or p.revision != q.revision or p.seq_lo != q.seq_lo or p.row != q.row) return false;
        if (!std.mem.eql(u8, p.id, q.id)) return false;
    }
    for (x.tombstones, y.tombstones) |p, q| {
        if (p.revision != q.revision or !std.mem.eql(u8, p.id, q.id)) return false;
    }
    return true;
}

/// The manifest after the swap: the run replaced by the result. An empty result leaves no segment.
fn after(a: Allocator, w: World, m: Result) ![]cp.Source {
    var out: std.ArrayList(cp.Source) = .empty;
    var placed = false;
    for (w.sources) |s| {
        if (!inSpan(s, w.span)) {
            try out.append(a, s);
            continue;
        }
        if (placed) continue;
        placed = true;
        const rows = try a.alloc(cp.RowKey, m.rows.len);
        for (rows, m.rows) |*d, x| d.* = .{ .partition = x.partition, .id = x.id, .revision = x.revision };
        try out.append(a, .{ .seq_lo = w.span.seq_lo, .seq_hi = w.span.seq_hi, .rows = rows, .tombstones = m.tombstones });
    }
    return out.items;
}

/// What a reader sees of `id`, with the dead rule of section 5.7: the one row that no segment of
/// higher seq_lo covers. `LiveTwice` when a revision is live in two places.
fn liveRow(sources: []const cp.Source, id: []const u8) error{LiveTwice}!?cp.RowKey {
    var found: ?cp.RowKey = null;
    for (sources, 0..) |s, si| for (s.rows) |x| {
        if (!std.mem.eql(u8, x.id, id)) continue;
        var dead = false;
        for (sources[si + 1 ..]) |later| {
            for (later.rows) |y| dead = dead or std.mem.eql(u8, y.id, id);
            for (later.tombstones) |y| dead = dead or std.mem.eql(u8, y.id, id);
        }
        if (dead) continue;
        if (found != null) return error.LiveTwice;
        found = x;
    };
    return found;
}

/// Reads give the same answer for every id before and after.
fn sameReads(a: Allocator, w: World, m: Result) !bool {
    const then = try after(a, w, m);
    for (id_pool) |id| {
        const x = try liveRow(w.sources, id);
        const y = try liveRow(then, id);
        if ((x == null) != (y == null)) return false;
        if (x) |p| if (p.revision != y.?.revision or p.partition != y.?.partition) return false;
    }
    return true;
}

fn view(m: cp.Merged) Result {
    return .{ .rows = m.rows, .tombstones = m.tombstones };
}

fn hasPartition(rows: anytype, p: u32) bool {
    for (rows) |x| if (x.partition == p) return true;
    return false;
}

test "canopy compaction: 1000 seeded merges equal the slow reference, in any input order" {
    var seen: struct { superseded: u64 = 0, settled: u64 = 0, kept: u64 = 0, emptied: u64 = 0, no_rows: u64 = 0, nothing: u64 = 0 } = .{};
    var caught = [_]u32{0} ** 4; // seeds on which the reads show a wrong rule
    for (0..seeds) |seed| {
        errdefer std.debug.print("seed {d}\n", .{seed});
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        var prng = std.Random.DefaultPrng.init(0xc12_0000 + seed);
        const r = prng.random();
        const w = try makeWorld(a, r);

        var m = try cp.merge(testing.allocator, w.sources, w.span);
        defer m.deinit(testing.allocator);
        try testing.expect(same(view(m), try reference(a, w, .right)));
        try testing.expect(try sameReads(a, w, view(m)));

        const shuffled = try a.dupe(cp.Source, w.sources);
        for (0..3) |_| {
            r.shuffle(cp.Source, shuffled);
            try testing.expect(same(view(m), view(try cp.merge(a, shuffled, w.span))));
        }

        var inputs: u64 = 0;
        for (w.sources) |s| if (inSpan(s, w.span)) {
            inputs += s.rows.len + s.tombstones.len;
        };
        try testing.expectEqual(inputs, m.rows.len + m.tombstones.len + m.superseded + m.settled);

        // The result is what the format of section 5.1 takes.
        if (m.form() == .segment) {
            const rows = try a.alloc(ts.Row, m.rows.len);
            for (rows, m.rows) |*d, x| d.* = .{ .partition = x.partition, .id = x.id, .revision = x.revision, .vector = &.{1.0} };
            _ = try ts.encodedLen(.{ .space_id = [_]u8{1} ** 33, .dims = 1, .rows = rows, .tombstones = m.tombstones });
        } else {
            try testing.expectEqual(@as(usize, 0), m.rows.len);
            try testing.expectEqual(m.form() == .nothing, m.tombstones.len == 0);
            seen.no_rows += 1;
            if (m.form() == .nothing) seen.nothing += 1;
        }

        seen.superseded += m.superseded;
        seen.settled += m.settled;
        seen.kept += m.tombstones.len;
        for (0..5) |p| {
            var had = false;
            for (w.sources) |s| had = had or (inSpan(s, w.span) and hasPartition(s.rows, @intCast(p)));
            if (had and !hasPartition(m.rows, @intCast(p))) seen.emptied += 1;
        }
        inline for (.{ Rule.settle_despite_outside, Rule.settle_despite_older, Rule.keep_lower_revision }) |rule| {
            const wrong = try reference(a, w, rule);
            const ok = sameReads(a, w, wrong) catch |err| switch (err) {
                error.LiveTwice => false,
                else => return err,
            };
            if (!ok) {
                caught[@intFromEnum(rule)] += 1;
                // A wrong rule that changes an answer also differs from the merge.
                try testing.expect(!same(view(m), wrong));
            }
        }
    }
    // The seeds reach every case the comparison is about.
    try testing.expect(seen.superseded > seeds);
    try testing.expect(seen.settled > 100);
    try testing.expect(seen.kept > 100);
    try testing.expect(seen.emptied > 100);
    try testing.expect(seen.no_rows > 0);
    try testing.expect(seen.nothing > 0);
    // Each planted wrong rule changes what a reader sees.
    for (caught[1..]) |c| try testing.expect(c > 20);
}

fn src(lo: u64, rows: []const cp.RowKey, tombs: []const cp.Tombstone) cp.Source {
    return .{ .seq_lo = lo, .seq_hi = lo, .rows = rows, .tombstones = tombs };
}

test "canopy compaction: a tombstone goes only when no segment outside the merge holds its id" {
    const a = testing.allocator;
    const other = [_]cp.RowKey{.{ .partition = 0, .id = "z", .revision = 1 }};
    const row1 = [_]cp.RowKey{.{ .partition = 3, .id = "x", .revision = 1 }};
    const row3 = [_]cp.RowKey{.{ .partition = 3, .id = "x", .revision = 3 }};
    const tomb2 = [_]cp.Tombstone{.{ .id = "x", .revision = 2 }};
    const y = [_]cp.RowKey{.{ .partition = 0, .id = "y", .revision = 1 }};

    // The deleted row is in the merge: both go.
    var m = try cp.merge(a, &.{ src(1, &row1, &.{}), src(2, &y, &tomb2) }, .{ .seq_lo = 1, .seq_hi = 2 });
    try testing.expectEqual(@as(usize, 0), m.tombstones.len);
    try testing.expectEqual(@as(u64, 1), m.settled);
    try testing.expectEqual(@as(usize, 1), m.rows.len);
    try testing.expectEqualStrings("y", m.rows[0].id);
    m.deinit(a);
    // An older segment outside still holds the row: the tombstone stays, else the row comes back.
    m = try cp.merge(a, &.{ src(1, &row1, &.{}), src(2, &y, &tomb2), src(3, &other, &.{}) }, .{ .seq_lo = 2, .seq_hi = 3 });
    try testing.expectEqual(@as(usize, 1), m.tombstones.len);
    try testing.expectEqual(@as(u64, 2), m.tombstones[0].revision);
    m.deinit(a);
    // A newer segment outside holds the id: the tombstone stays too.
    m = try cp.merge(a, &.{ src(1, &other, &.{}), src(2, &y, &tomb2), src(3, &row3, &.{}) }, .{ .seq_lo = 1, .seq_hi = 2 });
    try testing.expectEqual(@as(usize, 1), m.tombstones.len);
    m.deinit(a);
    // Written again after the delete, all in the merge: only the new row stays.
    m = try cp.merge(a, &.{ src(1, &row1, &.{}), src(2, &y, &tomb2), src(3, &row3, &.{}) }, .{ .seq_lo = 1, .seq_hi = 3 });
    defer m.deinit(a);
    try testing.expectEqual(@as(usize, 0), m.tombstones.len);
    try testing.expectEqual(@as(usize, 2), m.rows.len);
    try testing.expectEqual(@as(u64, 3), m.rows[1].revision);
    try testing.expectEqual(@as(u64, 3), m.rows[1].seq_lo);
}

test "canopy compaction: merge refuses broken input by name" {
    const a = testing.allocator;
    const x1 = [_]cp.RowKey{.{ .partition = 0, .id = "x", .revision = 1 }};
    const x2 = [_]cp.RowKey{.{ .partition = 0, .id = "x", .revision = 2 }};
    const y1 = [_]cp.RowKey{.{ .partition = 0, .id = "y", .revision = 1 }};
    const all: cp.Span = .{ .seq_lo = 1, .seq_hi = 9 };
    const Case = struct { want: anyerror, sources: []const cp.Source, span: cp.Span = all };
    const long = [_]u8{'i'} ** 161;
    const cases = [_]Case{
        .{ .want = error.InvalidSeqRange, .sources = &.{src(1, &x1, &.{})}, .span = .{ .seq_lo = 2, .seq_hi = 1 } },
        .{ .want = error.InvalidSeqRange, .sources = &.{.{ .seq_lo = 2, .seq_hi = 1, .rows = &x1 }} },
        .{ .want = error.EmptySegment, .sources = &.{src(1, &.{}, &.{})} },
        .{ .want = error.EmptySpan, .sources = &.{} },
        .{ .want = error.EmptySpan, .sources = &.{src(10, &x1, &.{})} },
        .{ .want = error.SpanCutsSegment, .sources = &.{.{ .seq_lo = 8, .seq_hi = 10, .rows = &x1 }} },
        .{ .want = error.SpanCutsSegment, .sources = &.{.{ .seq_lo = 0, .seq_hi = 10, .rows = &x1 }} },
        .{ .want = error.OverlappingSeqRange, .sources = &.{ .{ .seq_lo = 1, .seq_hi = 3, .rows = &x1 }, src(3, &y1, &.{}) } },
        .{ .want = error.OverlappingSeqRange, .sources = &.{ src(1, &x1, &.{}), .{ .seq_lo = 11, .seq_hi = 13, .rows = &x2 }, src(12, &y1, &.{}) } },
        .{ .want = error.InvalidId, .sources = &.{src(1, &.{.{ .partition = 0, .id = "", .revision = 1 }}, &.{})} },
        .{ .want = error.InvalidId, .sources = &.{src(1, &.{.{ .partition = 0, .id = &long, .revision = 1 }}, &.{})} },
        .{ .want = error.InvalidId, .sources = &.{src(1, &x1, &.{.{ .id = "\xff", .revision = 1 }})} },
        .{ .want = error.InvalidRevision, .sources = &.{src(1, &.{.{ .partition = 0, .id = "x", .revision = 0 }}, &.{})} },
        .{ .want = error.InvalidRevision, .sources = &.{src(1, &x1, &.{.{ .id = "y", .revision = 0 }})} },
        .{ .want = error.UnsortedRows, .sources = &.{src(1, &.{ y1[0], x1[0] }, &.{})} },
        .{ .want = error.UnsortedRows, .sources = &.{src(1, &.{ x1[0], x2[0] }, &.{})} },
        .{ .want = error.UnsortedRows, .sources = &.{src(1, &.{ .{ .partition = 1, .id = "a", .revision = 1 }, x1[0] }, &.{})} },
        .{ .want = error.UnsortedRows, .sources = &.{ src(1, &x1, &.{}), src(10, &.{ y1[0], x2[0] }, &.{}) } },
        .{ .want = error.UnsortedTombstones, .sources = &.{src(1, &x1, &.{ .{ .id = "b", .revision = 1 }, .{ .id = "a", .revision = 1 } })} },
        .{ .want = error.DuplicateId, .sources = &.{src(1, &.{ x1[0], .{ .partition = 1, .id = "x", .revision = 2 } }, &.{})} },
        .{ .want = error.DuplicateId, .sources = &.{src(1, &x1, &.{.{ .id = "x", .revision = 2 }})} },
        // The same id: a later segment with a lower or an equal revision, inside and outside.
        .{ .want = error.RevisionOrder, .sources = &.{ src(1, &x2, &.{}), src(2, &x1, &.{}) } },
        .{ .want = error.RevisionOrder, .sources = &.{ src(1, &x1, &.{}), src(2, &x1, &.{}) } },
        .{ .want = error.RevisionOrder, .sources = &.{ src(1, &x1, &.{}), src(2, &y1, &.{}), src(10, &x1, &.{}) } },
        .{ .want = error.RevisionOrder, .sources = &.{ src(0, &x2, &.{}), src(1, &x2, &.{}) } },
    };
    for (cases, 0..) |c, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        try testing.expectError(c.want, cp.merge(a, c.sources, c.span));
    }
}

test "canopy compaction: merge gives every byte back when memory runs out" {
    const ok = [_]cp.RowKey{ .{ .partition = 0, .id = "x", .revision = 1 }, .{ .partition = 1, .id = "y", .revision = 1 } };
    const tomb = [_]cp.Tombstone{.{ .id = "x", .revision = 2 }};
    const later = [_]cp.RowKey{.{ .partition = 0, .id = "z", .revision = 2 }};
    const Run = struct {
        fn run(a: Allocator, sources: []const cp.Source) !void {
            var m = try cp.merge(a, sources, .{ .seq_lo = 2, .seq_hi = 3 });
            defer m.deinit(a);
            try testing.expectEqual(@as(usize, 1), m.tombstones.len);
        }
    };
    const sources = [_]cp.Source{ src(1, &ok, &.{}), src(2, &later, &.{}), src(3, &.{.{ .partition = 0, .id = "y", .revision = 2 }}, &tomb) };
    try testing.checkAllAllocationFailures(testing.allocator, Run.run, .{@as([]const cp.Source, &sources)});
}

test "canopy compaction: tier" {
    const T = struct { rows: u32, target: u32, want: u8 };
    for ([_]T{
        .{ .rows = 1, .target = 100, .want = 0 },
        .{ .rows = 99, .target = 100, .want = 0 },
        .{ .rows = 100, .target = 100, .want = 1 },
        .{ .rows = 199, .target = 100, .want = 1 },
        .{ .rows = 200, .target = 100, .want = 2 },
        .{ .rows = 399, .target = 100, .want = 2 },
        .{ .rows = 400, .target = 100, .want = 3 },
        .{ .rows = 1, .target = 1, .want = 1 },
        .{ .rows = std.math.maxInt(u32), .target = 1, .want = 32 },
        .{ .rows = std.math.maxInt(u32), .target = std.math.maxInt(u32), .want = 1 },
    }) |t| try testing.expectEqual(t.want, try cp.tier(t.rows, t.target));
    try testing.expectError(error.ZeroSegmentTargetRows, cp.tier(1, 0));
    try testing.expectError(error.EmptySegment, cp.tier(0, 1));
}

/// Slow, plain choice: every (first, last) pair.
fn referenceChoice(limits: cp.Limits, s: []const cp.Sealed) !?cp.Choice {
    var best: ?cp.Choice = null;
    for (0..s.len) |i| for (i..s.len) |j| {
        const t = try cp.tier(s[i].rows, limits.segment_target_rows);
        if (try cp.tier(s[j].rows, limits.segment_target_rows) != t) continue;
        var of_tier: u32 = 0;
        var carried: u64 = 0;
        for (s[i .. j + 1]) |x| {
            if (try cp.tier(x.rows, limits.segment_target_rows) == t) of_tier += 1 else carried += x.rows;
        }
        if (of_tier != limits.compaction_fan_in) continue;
        const c: cp.Choice = .{ .tier = t, .first = i, .count = j - i + 1, .span = .{ .seq_lo = s[i].seq_lo, .seq_hi = s[j].seq_hi }, .carried_rows = carried };
        const b = best orelse {
            best = c;
            continue;
        };
        if (carried != b.carried_rows) {
            if (carried < b.carried_rows) best = c;
        } else if (t != b.tier) {
            if (t < b.tier) best = c;
        } else if (c.span.seq_lo < b.span.seq_lo) best = c;
    };
    return best;
}

test "canopy compaction: 1000 seeded choices equal the slow reference; due exactly at the fan-in" {
    var due_n: u32 = 0;
    var idle: u32 = 0;
    var carrying: u32 = 0;
    for (0..seeds) |seed| {
        errdefer std.debug.print("seed {d}\n", .{seed});
        var prng = std.Random.DefaultPrng.init(0xc12_1000 + seed);
        const r = prng.random();
        var buf: [14]cp.Sealed = undefined;
        const s = buf[0..r.uintAtMost(usize, buf.len)];
        const limits: cp.Limits = .{ .compaction_fan_in = r.intRangeAtMost(u32, 2, 5), .segment_target_rows = r.intRangeAtMost(u32, 1, 40) };
        var seq: u64 = 0;
        for (s) |*x| {
            const lo = seq + r.intRangeAtMost(u64, 1, 3);
            seq = lo + r.uintLessThan(u64, 4);
            x.* = .{ .seq_lo = lo, .seq_hi = seq, .rows = r.intRangeAtMost(u32, 1, 200), .tombs = r.uintLessThan(u32, 9) };
        }
        const got = try cp.choose(limits, s);
        try testing.expectEqualDeep(try referenceChoice(limits, s), got);
        try testing.expectEqualDeep(got, try cp.choose(limits, s));
        var counts = [_]u32{0} ** 33;
        for (s) |x| counts[try cp.tier(x.rows, limits.segment_target_rows)] += 1;
        var due = false;
        for (counts) |c| due = due or c >= limits.compaction_fan_in;
        try testing.expectEqual(due, got != null);
        if (got) |c| {
            due_n += 1;
            if (c.count > limits.compaction_fan_in) carrying += 1;
        } else idle += 1;
    }
    try testing.expect(due_n > 100 and idle > 100 and carrying > 100);
}

test "canopy compaction: choose refuses a limit of 0 and a broken order by name" {
    const ok: cp.Limits = .{ .compaction_fan_in = 2, .segment_target_rows = 10 };
    const one = cp.Sealed{ .seq_lo = 1, .seq_hi = 2, .rows = 5, .tombs = 0 };
    const two = cp.Sealed{ .seq_lo = 3, .seq_hi = 4, .rows = 5, .tombs = 0 };
    // Also with nothing to merge: a wrong limit is never silent.
    try testing.expectError(error.ZeroCompactionFanIn, cp.choose(.{ .compaction_fan_in = 0, .segment_target_rows = 10 }, &.{}));
    try testing.expectError(error.CompactionFanInOfOne, cp.choose(.{ .compaction_fan_in = 1, .segment_target_rows = 10 }, &.{}));
    try testing.expectError(error.ZeroSegmentTargetRows, cp.choose(.{ .compaction_fan_in = 2, .segment_target_rows = 0 }, &.{}));
    try testing.expectError(error.UnsortedSegments, cp.choose(ok, &.{ two, one }));
    try testing.expectError(error.OverlappingSeqRange, cp.choose(ok, &.{ one, .{ .seq_lo = 2, .seq_hi = 4, .rows = 5, .tombs = 0 } }));
    try testing.expectError(error.InvalidSeqRange, cp.choose(ok, &.{.{ .seq_lo = 2, .seq_hi = 1, .rows = 5, .tombs = 0 }}));
    try testing.expectError(error.EmptySegment, cp.choose(ok, &.{.{ .seq_lo = 1, .seq_hi = 1, .rows = 0, .tombs = 3 }}));
    try testing.expectEqual(@as(?cp.Choice, null), try cp.choose(ok, &.{}));
    try testing.expectEqual(@as(?cp.Choice, null), try cp.choose(ok, &.{one}));
    try testing.expectEqual(@as(usize, 2), (try cp.choose(ok, &.{ one, two })).?.count);
    // A run whose rows or tombstones do not fit one segment is not chosen.
    const big = std.math.maxInt(u32);
    try testing.expectEqual(@as(?cp.Choice, null), try cp.choose(ok, &.{ .{ .seq_lo = 1, .seq_hi = 2, .rows = big, .tombs = 0 }, .{ .seq_lo = 3, .seq_hi = 4, .rows = big, .tombs = 0 } }));
    try testing.expectEqual(@as(?cp.Choice, null), try cp.choose(ok, &.{ .{ .seq_lo = 1, .seq_hi = 2, .rows = 5, .tombs = big }, .{ .seq_lo = 3, .seq_hi = 4, .rows = 5, .tombs = 1 } }));
}
