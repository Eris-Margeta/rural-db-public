//! Canopy CV-12, sitting 1: which sealed segments are merged, and which entries the merged segment
//! holds (master spec chapter 21 sections 3.4, 5.1, 5.2, 5.7, 5.8 and 7 item 4).
//! Pure: no IO, no clock, no store. The code only says what stays; it deletes nothing.
//!
//! Tier. 0 below `segment_target_rows`, else 1 + floor(log2(rows / segment_target_rows)).
//!
//! Choice. Due exactly when `compaction_fan_in` segments of one tier exist. The manifest (section
//! 5.2) refuses overlapping sequence ranges, and "newer" is decided by `seq_lo` (section 5.7), so
//! the merge always takes a gapless run of the manifest: a segment that lies between two chosen
//! ones goes along, whatever its tier. Leaving it out would put a merged row in front of or behind
//! an entry it must not pass. Of all runs that hold `compaction_fan_in` segments of one tier, the
//! one that takes along the fewest rows of other tiers wins, then the lowest tier, then the oldest.
//!
//! Merge. Per id the entry with the highest revision stays, once:
//!   - a row stays unless a newer segment outside the merge holds its id (then it is superseded);
//!   - a tombstone stays while any segment outside the merge, older or newer, holds its id;
//!     otherwise it is settled and goes.
//! Rows come out by (partition, id), tombstones by id: the order of section 5.1. Every output row
//! names its source (`seq_lo` of the segment and the row number there), so the vector bits are
//! copied from the source and never pass through this file.
//! For one id a later segment always has a higher revision (section 5.8). Input that says otherwise
//! is refused (`RevisionOrder`): there "highest revision" and "newest segment" would disagree.
//! An id twice in one segment is refused for the merged segments; for the others it is the strict
//! decode of section 5.1 that refuses it.
//!
//! What sitting 2 takes: writing the merged truth segment through the blob port, sync, re-read and
//! strict decode with recomputed part roots; the dead bitmaps recomputed (a dropped row changes no
//! bit elsewhere; a bitmap of a merged segment goes with it); the manifest swap (generation + 1,
//! same `sealed_through`) in one commit; the crash matrix. It must also answer:
//!   - `Merged.form`: section 5.1 has no segment without rows. `.nothing` = the swap only removes the
//!     entries; `.tombstones_only` = there is nothing that can be written, so the inputs stay;
//!   - a settled tombstone takes the memory of its revision along: a later put of that id with a
//!     lower revision is no longer `StaleRevision` once the store has forgotten the id;
//!   - every segment of the current manifest has to be passed to `merge`, not only the chosen ones.
//! What sitting 3 takes: `BlobPort.remove`, delete in the arena, pinned generations, retention and
//! the sweep, and the limits in the service configuration.
const std = @import("std");
const ts = @import("truth_segment.zig");
const Allocator = std.mem.Allocator;

pub const Tombstone = ts.Tombstone;

/// Both come from configuration (section 10); no value is compiled in.
pub const Limits = struct {
    compaction_fan_in: u32,
    segment_target_rows: u32,
};

pub const Error = error{
    /// `compaction_fan_in` is 0.
    ZeroCompactionFanIn,
    /// `compaction_fan_in` is 1: a merge of one segment is due for ever.
    CompactionFanInOfOne,
    /// `segment_target_rows` is 0.
    ZeroSegmentTargetRows,
    /// A segment without rows (section 5.1 requires 1..2^32-1).
    EmptySegment,
    /// seq_hi < seq_lo, in a segment or in the span.
    InvalidSeqRange,
    /// `choose`: not in ascending `seq_lo`.
    UnsortedSegments,
    /// Two segments share a sequence number.
    OverlappingSeqRange,
    /// `merge`: no segment lies in the span.
    EmptySpan,
    /// `merge`: a segment lies partly in the span.
    SpanCutsSegment,
    /// Id of 0 or more than 160 bytes, or not UTF-8.
    InvalidId,
    /// Revision 0.
    InvalidRevision,
    /// Rows of a segment not strictly ascending by (partition, id).
    UnsortedRows,
    /// Tombstones of a segment not strictly ascending by id.
    UnsortedTombstones,
    /// An id twice in one merged segment.
    DuplicateId,
    /// A later segment holds an id with a revision that is not higher.
    RevisionOrder,
    /// More rows or tombstones than a truth segment can hold (2^32-1).
    TooManyEntries,
};

const max_entries = std.math.maxInt(u32);

pub fn checkLimits(limits: Limits) Error!void {
    if (limits.compaction_fan_in == 0) return error.ZeroCompactionFanIn;
    if (limits.compaction_fan_in == 1) return error.CompactionFanInOfOne;
    if (limits.segment_target_rows == 0) return error.ZeroSegmentTargetRows;
}

/// Size tier of a segment: 0..32.
pub fn tier(rows: u32, segment_target_rows: u32) Error!u8 {
    if (segment_target_rows == 0) return error.ZeroSegmentTargetRows;
    if (rows == 0) return error.EmptySegment;
    if (rows < segment_target_rows) return 0;
    return @as(u8, 1) + std.math.log2_int(u32, rows / segment_target_rows);
}

/// What `choose` reads of a manifest entry (section 5.2).
pub const Sealed = struct { seq_lo: u64, seq_hi: u64, rows: u32, tombs: u32 };

/// Inclusive sequence range.
pub const Span = struct { seq_lo: u64, seq_hi: u64 };

pub const Choice = struct {
    /// Tier of the `compaction_fan_in` segments that made the merge due.
    tier: u8,
    /// The run is `segments[first..][0..count]`; count >= compaction_fan_in.
    first: usize,
    count: usize,
    span: Span,
    /// Rows of the segments that only go along because they lie between.
    carried_rows: u64,
};

/// The next merge for the segments of one manifest, in manifest order; null when none is due.
pub fn choose(limits: Limits, segments: []const Sealed) Error!?Choice {
    try checkLimits(limits);
    for (segments, 0..) |s, i| {
        if (s.seq_hi < s.seq_lo) return error.InvalidSeqRange;
        if (s.rows == 0) return error.EmptySegment;
        if (i > 0) {
            if (s.seq_lo < segments[i - 1].seq_lo) return error.UnsortedSegments;
            if (s.seq_lo <= segments[i - 1].seq_hi) return error.OverlappingSeqRange;
        }
    }
    var best: ?Choice = null;
    for (segments, 0..) |start, first| {
        const t = try tier(start.rows, limits.segment_target_rows);
        var members: u32 = 0;
        var carried: u64 = 0;
        var rows: u64 = 0;
        var tombs: u64 = 0;
        for (segments[first..], first..) |s, i| {
            rows += s.rows;
            tombs += s.tombs;
            // The bound is on the input: the merged segment can only be smaller.
            if (rows > max_entries or tombs > max_entries) break;
            if (try tier(s.rows, limits.segment_target_rows) != t) {
                carried += s.rows;
                continue;
            }
            members += 1;
            if (members < limits.compaction_fan_in) continue;
            const c: Choice = .{
                .tier = t,
                .first = first,
                .count = i - first + 1,
                .span = .{ .seq_lo = start.seq_lo, .seq_hi = s.seq_hi },
                .carried_rows = carried,
            };
            // Equal keys keep the earlier start: the oldest run.
            if (best == null or c.carried_rows < best.?.carried_rows or
                (c.carried_rows == best.?.carried_rows and c.tier < best.?.tier)) best = c;
            break;
        }
    }
    return best;
}

/// A row without its vector.
pub const RowKey = struct { partition: u32, id: []const u8, revision: u64 };

/// The entries of one segment, in the order of section 5.1.
pub const Source = struct {
    seq_lo: u64,
    seq_hi: u64,
    rows: []const RowKey,
    tombstones: []const Tombstone = &.{},
};

/// A row of the merged segment; its vector is row `row` of the segment that starts at `seq_lo`.
pub const MergedRow = struct {
    partition: u32,
    id: []const u8,
    revision: u64,
    seq_lo: u64,
    row: u32,
};

pub const Form = enum { segment, tombstones_only, nothing };

/// Ids borrow from the sources.
pub const Merged = struct {
    rows: []MergedRow,
    tombstones: []Tombstone,
    /// Rows and tombstones that went because an entry of the same id is newer.
    superseded: u64,
    /// Tombstones that went because no segment outside the merge holds the id.
    settled: u64,

    pub fn form(self: Merged) Form {
        if (self.rows.len > 0) return .segment;
        return if (self.tombstones.len > 0) .tombstones_only else .nothing;
    }

    pub fn deinit(self: *Merged, a: Allocator) void {
        a.free(self.rows);
        a.free(self.tombstones);
        self.* = undefined;
    }
};

const Entry = struct {
    id: []const u8,
    revision: u64,
    seq_lo: u64,
    /// null = tombstone.
    row: ?struct { partition: u32, index: u32 },

    fn lt(_: void, x: Entry, y: Entry) bool {
        return switch (std.mem.order(u8, x.id, y.id)) {
            .lt => true,
            .gt => false,
            .eq => x.seq_lo < y.seq_lo,
        };
    }
};

/// All merged entries of one id.
const Group = struct {
    newest: Entry,
    lowest_revision: u64,
    older_outside: bool = false,
    newer_outside: bool = false,
};

fn checkEntry(id: []const u8, revision: u64) Error!void {
    if (id.len == 0 or id.len > ts.max_id_bytes or !std.unicode.utf8ValidateSlice(id)) return error.InvalidId;
    if (revision == 0) return error.InvalidRevision;
}

fn checkSource(s: Source) Error!void {
    if (s.seq_hi < s.seq_lo) return error.InvalidSeqRange;
    if (s.rows.len == 0) return error.EmptySegment;
    if (s.rows.len > max_entries or s.tombstones.len > max_entries) return error.TooManyEntries;
    for (s.rows, 0..) |r, i| {
        try checkEntry(r.id, r.revision);
        if (i == 0) continue;
        const p = s.rows[i - 1];
        if (r.partition < p.partition) return error.UnsortedRows;
        if (r.partition == p.partition and std.mem.order(u8, p.id, r.id) != .lt) return error.UnsortedRows;
    }
    for (s.tombstones, 0..) |t, i| {
        try checkEntry(t.id, t.revision);
        if (i > 0 and std.mem.order(u8, s.tombstones[i - 1].id, t.id) != .lt) return error.UnsortedTombstones;
    }
}

fn isInside(s: Source, span: Span) bool {
    return s.seq_lo >= span.seq_lo and s.seq_hi <= span.seq_hi;
}

fn noteOutside(groups: []Group, id: []const u8, revision: u64, newer: bool) Error!void {
    const at = std.sort.binarySearch(Group, groups, id, struct {
        fn cmp(key: []const u8, g: Group) std.math.Order {
            return std.mem.order(u8, key, g.newest.id);
        }
    }.cmp) orelse return;
    const g = &groups[at];
    if (newer) {
        if (revision <= g.newest.revision) return error.RevisionOrder;
        g.newer_outside = true;
    } else {
        if (revision >= g.lowest_revision) return error.RevisionOrder;
        g.older_outside = true;
    }
}

/// Merge the segments of `sources` that lie in `span`. `sources` are all segments of the manifest,
/// in any order: those outside the span decide which tombstones are settled.
pub fn merge(a: Allocator, sources: []const Source, span: Span) (Error || Allocator.Error)!Merged {
    if (span.seq_hi < span.seq_lo) return error.InvalidSeqRange;
    const ranges = try a.alloc(Span, sources.len);
    defer a.free(ranges);
    var n_entries: usize = 0;
    var n_inside: usize = 0;
    for (sources, ranges) |s, *r| {
        try checkSource(s);
        r.* = .{ .seq_lo = s.seq_lo, .seq_hi = s.seq_hi };
        if (isInside(s, span)) {
            n_inside += 1;
            n_entries += s.rows.len + s.tombstones.len;
        } else if (s.seq_hi >= span.seq_lo and s.seq_lo <= span.seq_hi) return error.SpanCutsSegment;
    }
    if (n_inside == 0) return error.EmptySpan;
    std.sort.pdq(Span, ranges, {}, struct {
        fn lt(_: void, x: Span, y: Span) bool {
            return x.seq_lo < y.seq_lo;
        }
    }.lt);
    for (ranges[1..], ranges[0 .. ranges.len - 1]) |r, p| if (r.seq_lo <= p.seq_hi) return error.OverlappingSeqRange;

    // 1. the merged entries by (id, age), then one group per id.
    const entries = try a.alloc(Entry, n_entries);
    defer a.free(entries);
    var at: usize = 0;
    for (sources) |s| if (isInside(s, span)) {
        for (s.rows, 0..) |r, i| {
            entries[at] = .{ .id = r.id, .revision = r.revision, .seq_lo = s.seq_lo, .row = .{ .partition = r.partition, .index = @intCast(i) } };
            at += 1;
        }
        for (s.tombstones) |t| {
            entries[at] = .{ .id = t.id, .revision = t.revision, .seq_lo = s.seq_lo, .row = null };
            at += 1;
        }
    };
    std.sort.pdq(Entry, entries, {}, Entry.lt);
    const group_buf = try a.alloc(Group, n_entries);
    defer a.free(group_buf);
    var n_groups: usize = 0;
    for (entries) |e| {
        if (n_groups > 0) {
            const g = &group_buf[n_groups - 1];
            if (std.mem.eql(u8, g.newest.id, e.id)) {
                if (g.newest.seq_lo == e.seq_lo) return error.DuplicateId;
                if (e.revision <= g.newest.revision) return error.RevisionOrder;
                g.newest = e;
                continue;
            }
        }
        group_buf[n_groups] = .{ .newest = e, .lowest_revision = e.revision };
        n_groups += 1;
    }
    const groups = group_buf[0..n_groups];

    // 2. what the segments outside the merge hold of these ids.
    for (sources) |s| if (!isInside(s, span)) {
        const newer = s.seq_lo > span.seq_hi;
        for (s.rows) |r| try noteOutside(groups, r.id, r.revision, newer);
        for (s.tombstones) |t| try noteOutside(groups, t.id, t.revision, newer);
    };

    // 3. what stays.
    var n_rows: usize = 0;
    var n_tombs: usize = 0;
    for (groups) |g| {
        if (g.newest.row != null) {
            if (!g.newer_outside) n_rows += 1;
        } else if (g.older_outside or g.newer_outside) n_tombs += 1;
    }
    if (n_rows > max_entries or n_tombs > max_entries) return error.TooManyEntries;
    const rows = try a.alloc(MergedRow, n_rows);
    errdefer a.free(rows);
    const tombs = try a.alloc(Tombstone, n_tombs);
    var superseded: u64 = n_entries - n_groups;
    var settled: u64 = 0;
    var ri: usize = 0;
    var ti: usize = 0;
    for (groups) |g| {
        const e = g.newest;
        if (e.row) |r| {
            if (g.newer_outside) {
                superseded += 1;
                continue;
            }
            rows[ri] = .{ .partition = r.partition, .id = e.id, .revision = e.revision, .seq_lo = e.seq_lo, .row = r.index };
            ri += 1;
        } else if (g.older_outside or g.newer_outside) {
            tombs[ti] = .{ .id = e.id, .revision = e.revision };
            ti += 1;
        } else settled += 1;
    }
    std.sort.pdq(MergedRow, rows, {}, struct {
        fn lt(_: void, x: MergedRow, y: MergedRow) bool {
            if (x.partition != y.partition) return x.partition < y.partition;
            return std.mem.order(u8, x.id, y.id) == .lt;
        }
    }.lt);
    return .{ .rows = rows, .tombstones = tombs, .superseded = superseded, .settled = settled };
}
