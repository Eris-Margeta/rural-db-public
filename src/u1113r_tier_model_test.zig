//! Executable model of the hot/cold tier protocol.
//!
//! Explicit-state, breadth-first enumeration of every interleaving of a small
//! system: 2 nodes, up to 4 landings, the hot process (landings, journal), the
//! write-back worker (cold generations), an external publisher, and a crash at
//! any step of the hot process, of the write-back, or of the whole machine.
//! A whole-machine crash loses RAM and any disk write that was not fsynced;
//! every subset of unsynced writes is tried.
//!
//! SOFT landing = ACCEPTED (in the RAM store). HARD landing = DURABLE (a cold
//! generation containing it is complete and named by a durable CURRENT).
//!
//! The correct protocol must hold every invariant. Three mutated protocols
//! (wrong copy order, rename before fsync, prune before durable) and one
//! without journal repair must each be rejected.
const std = @import("std");
const testing = std.testing;

const max_landings = 4;
const node_count = 2;

const Step = enum { fsync_journal, capture, copy_blobs, sync_blobs, copy_segments, sync_segments, copy_heads, sync_heads, write_manifest, sync_manifest, rename_current, sync_parent, prune };

const Protocol = struct {
    name: []const u8,
    steps: []const Step,
    /// After a hot-process crash, rewrite journal lines for every ACCEPTED
    /// landing before accepting new ones.
    journal_repair: bool = true,
};

const correct: Protocol = .{ .name = "protocol", .steps = &.{ .fsync_journal, .capture, .copy_blobs, .sync_blobs, .copy_segments, .sync_segments, .copy_heads, .sync_heads, .write_manifest, .sync_manifest, .rename_current, .sync_parent, .prune } };
/// Blobs copied before the capture point: later landings' heads name blobs the
/// generation does not hold.
const wrong_copy_order: Protocol = .{ .name = "wrong-copy-order", .steps = &.{ .fsync_journal, .copy_blobs, .sync_blobs, .capture, .copy_segments, .sync_segments, .copy_heads, .sync_heads, .write_manifest, .sync_manifest, .rename_current, .sync_parent, .prune } };
/// CURRENT renamed while the generation's files are still unsynced.
const rename_before_fsync: Protocol = .{ .name = "rename-before-fsync", .steps = &.{ .fsync_journal, .capture, .copy_blobs, .copy_segments, .copy_heads, .write_manifest, .rename_current, .sync_blobs, .sync_segments, .sync_heads, .sync_manifest, .sync_parent, .prune } };
/// The previous generation is pruned before the new CURRENT is durable.
const prune_before_durable: Protocol = .{ .name = "prune-before-durable", .steps = &.{ .fsync_journal, .capture, .copy_blobs, .sync_blobs, .copy_segments, .sync_segments, .copy_heads, .sync_heads, .write_manifest, .sync_manifest, .rename_current, .prune, .sync_parent } };
const no_journal_repair: Protocol = .{ .name = "no-journal-repair", .steps = correct.steps, .journal_repair = false };

const File = enum(u2) { absent, written, synced };
const HotPc = enum(u2) { idle, blob_put, accepted, crashed };

/// One global state, packed so it can be hashed and deduplicated.
const S = packed struct(u64) {
    // Acknowledged history: landing k (0-based) went to node bit k.
    hist_len: u3 = 0,
    hist_nodes: u4 = 0,
    pending_node: u1 = 0,
    // Hot store (RAM): blob k present.
    hot_blobs: u4 = 0,
    hot_pc: HotPc = .idle,
    // Journal on disk: lines written (page cache) and fsynced.
    jw: u3 = 0,
    jd: u3 = 0,
    // Write-back worker and the generation it is building.
    wb_pc: u4 = 0,
    gen_h: u3 = 0,
    gen_blobs: u4 = 0,
    f_blobs: File = .absent,
    f_segments: File = .absent,
    f_heads: File = .absent,
    f_manifest: File = .absent,
    rename_pending: u1 = 0,
    // Durable CURRENT: the HARD watermark and the blobs its generation holds.
    cur_h: u3 = 0,
    cur_blobs: u4 = 0,
    cur_present: u1 = 1,
    // Highest landing published outside the machine.
    published: u3 = 0,
    _pad: u13 = 0,

    fn key(s: S) u64 {
        return @bitCast(s);
    }
};

const Violation = enum { durable_not_prefix, generation_not_closed, publication_above_watermark, journal_gap, incomplete_generation_named, pruned_generation_named, below_watermark, tree_hash_mismatch };

fn needed(h: u3) u4 {
    return @intCast((@as(u5, 1) << h) - 1);
}
fn bit(k: u3) u4 {
    return @as(u4, 1) << @intCast(k);
}

/// Tree hash of one node after the first `len` landings of the history.
fn treeHash(nodes: u4, len: u3, node: u1) u32 {
    var t: u32 = 0x811c9dc5 ^ @as(u32, node);
    for (0..len) |k| if (((nodes >> @intCast(k)) & 1) == node) {
        t = (t ^ @as(u32, @intCast(k + 1))) *% 0x01000193;
    };
    return t;
}
/// The same tree rebuilt as recovery does it: a generation base, then journal
/// lines replayed one by one through the landing path.
fn replayedTree(nodes: u4, base: u3, upto: u3, node: u1) u32 {
    var t = treeHash(nodes, base, node);
    var k: u3 = base;
    while (k < upto) : (k += 1) if (((nodes >> @intCast(k)) & 1) == node) {
        t = (t ^ @as(u32, k) + 1) *% 0x01000193;
    };
    return t;
}

fn always(s: S) ?Violation {
    if (s.cur_h > s.hist_len) return .durable_not_prefix;
    if (needed(s.cur_h) & ~s.cur_blobs != 0) return .generation_not_closed;
    if (s.published > s.cur_h) return .publication_above_watermark;
    std.debug.assert(s.jd <= s.jw and s.jw <= s.hist_len);
    return null;
}

fn clearGeneration(s: *S) void {
    s.wb_pc = 0;
    s.gen_h = 0;
    s.gen_blobs = 0;
    s.f_blobs = .absent;
    s.f_segments = .absent;
    s.f_heads = .absent;
    s.f_manifest = .absent;
}

const Sink = struct {
    list: *std.ArrayList(S),
    a: std.mem.Allocator,
    crash_outcomes: u64 = 0,
    fn emit(self: *Sink, s: S) !void {
        try self.list.append(self.a, s);
    }
};

fn writeBackStep(s: *S, step: Step) void {
    switch (step) {
        .fsync_journal => s.jd = s.jw,
        .capture => s.gen_h = s.hist_len,
        .copy_blobs => {
            s.gen_blobs = s.hot_blobs;
            s.f_blobs = .written;
        },
        .sync_blobs => s.f_blobs = .synced,
        .copy_segments => s.f_segments = .written,
        .sync_segments => s.f_segments = .synced,
        .copy_heads => s.f_heads = .written,
        .sync_heads => s.f_heads = .synced,
        .write_manifest => s.f_manifest = .written,
        .sync_manifest => s.f_manifest = .synced,
        .rename_current => s.rename_pending = 1,
        .sync_parent => if (s.rename_pending == 1) {
            s.cur_h = s.gen_h;
            s.cur_blobs = s.gen_blobs;
            s.cur_present = 1;
            s.rename_pending = 0;
        },
        // Deletes every generation except the one CURRENT names in the
        // directory (the renamed one if a rename is pending).
        .prune => if (s.rename_pending == 1) {
            s.cur_present = 0;
        },
    }
}

/// Whole-machine crash: RAM is lost, and every unsynced disk write may or may
/// not have reached the disk. Emits each recovered state.
fn machineCrash(s: S, sink: *Sink) !?Violation {
    const files = [_]File{ s.f_blobs, s.f_segments, s.f_heads, s.f_manifest };
    var written: u3 = 0;
    for (files) |f| written += @intFromBool(f == .written);
    for (0..@as(usize, s.rename_pending) + 1) |renamed| {
        const subsets: usize = if (renamed == 1) @as(usize, 1) << written else 1;
        for (0..subsets) |subset| {
            var h: u3 = undefined;
            var blobs: u4 = undefined;
            if (renamed == 1) {
                var w: u3 = 0;
                for (files) |f| switch (f) {
                    .synced => {},
                    .written => {
                        if ((subset >> w) & 1 == 0) return .incomplete_generation_named;
                        w += 1;
                    },
                    .absent => return .incomplete_generation_named,
                };
                if (needed(s.gen_h) & ~s.gen_blobs != 0) return .generation_not_closed;
                h = s.gen_h;
                blobs = s.gen_blobs;
            } else {
                if (s.cur_present == 0) return .pruned_generation_named;
                h = s.cur_h;
                blobs = s.cur_blobs;
            }
            var jp = s.jd;
            while (true) : (jp += 1) {
                sink.crash_outcomes += 1;
                const recovered = @max(h, jp);
                if (recovered < s.cur_h) return .below_watermark;
                if (recovered < s.published) return .publication_above_watermark;
                for (0..node_count) |n| {
                    const node: u1 = @intCast(n);
                    if (replayedTree(s.hist_nodes, h, recovered, node) != treeHash(s.hist_nodes, recovered, node)) return .tree_hash_mismatch;
                }
                var t: S = .{};
                t.hist_len = recovered;
                t.hist_nodes = s.hist_nodes & needed(recovered);
                t.hot_blobs = blobs | needed(recovered);
                t.jw = recovered;
                t.jd = recovered;
                t.cur_h = h;
                t.cur_blobs = blobs;
                t.published = s.published;
                try sink.emit(t);
                if (jp == s.jw) break;
            }
        }
    }
    return null;
}

fn successors(p: Protocol, s: S, sink: *Sink) !?Violation {
    // Hot process.
    switch (s.hot_pc) {
        .idle => if (s.hist_len < max_landings) for (0..node_count) |n| {
            var t = s;
            t.hot_blobs |= bit(s.hist_len);
            t.pending_node = @intCast(n);
            t.hot_pc = .blob_put;
            try sink.emit(t);
        },
        .blob_put => {
            var t = s;
            t.hist_nodes |= @as(u4, s.pending_node) << @intCast(s.hist_len);
            t.hist_len += 1;
            t.pending_node = 0;
            t.hot_pc = .accepted; // SOFT landing acknowledged.
            try sink.emit(t);
        },
        .accepted => {
            if (s.jw + 1 != s.hist_len) return .journal_gap;
            var t = s;
            t.jw = s.hist_len;
            t.hot_pc = .idle;
            try sink.emit(t);
        },
        .crashed => {
            var t = s;
            if (p.journal_repair) t.jw = s.hist_len;
            t.hot_pc = .idle;
            try sink.emit(t);
        },
    }
    if (s.hot_pc != .crashed) {
        var t = s;
        t.hot_pc = .crashed;
        t.pending_node = 0;
        try sink.emit(t);
    }
    // Write-back worker.
    if (s.wb_pc != 0 or (s.rename_pending == 0 and s.hist_len > s.cur_h)) {
        var t = s;
        writeBackStep(&t, p.steps[s.wb_pc]);
        t.wb_pc += 1;
        if (t.wb_pc == p.steps.len) clearGeneration(&t);
        try sink.emit(t);
    }
    if (s.wb_pc != 0 and s.rename_pending == 0) {
        // The worker dies; the partial generation is deleted on the next run.
        var t = s;
        clearGeneration(&t);
        try sink.emit(t);
    }
    // A worker that dies after the rename resumes at the same step: no new state.
    // External publisher: only up to the durable watermark.
    if (s.published < s.cur_h) {
        var t = s;
        t.published = s.cur_h;
        try sink.emit(t);
    }
    return machineCrash(s, sink);
}

const Result = struct { states: u64, transitions: u64, crash_outcomes: u64, max_depth: u64, violation: ?Violation };

fn explore(a: std.mem.Allocator, p: Protocol) !Result {
    var seen: std.AutoHashMapUnmanaged(u64, void) = .empty;
    defer seen.deinit(a);
    var queue: std.ArrayList(S) = .empty;
    defer queue.deinit(a);
    var depth: std.ArrayList(u32) = .empty;
    defer depth.deinit(a);
    var next: std.ArrayList(S) = .empty;
    defer next.deinit(a);
    var sink: Sink = .{ .list = &next, .a = a };
    const init: S = .{};
    try seen.put(a, init.key(), {});
    try queue.append(a, init);
    try depth.append(a, 0);
    var head: usize = 0;
    var transitions: u64 = 0;
    var max_depth: u64 = 0;
    while (head < queue.items.len) : (head += 1) {
        const s = queue.items[head];
        const d = depth.items[head];
        max_depth = @max(max_depth, d);
        if (always(s)) |v| return .{ .states = seen.count(), .transitions = transitions, .crash_outcomes = sink.crash_outcomes, .max_depth = max_depth, .violation = v };
        next.clearRetainingCapacity();
        if (try successors(p, s, &sink)) |v| return .{ .states = seen.count(), .transitions = transitions, .crash_outcomes = sink.crash_outcomes, .max_depth = max_depth, .violation = v };
        for (next.items) |t| {
            transitions += 1;
            const gop = try seen.getOrPut(a, t.key());
            if (gop.found_existing) continue;
            try queue.append(a, t);
            try depth.append(a, d + 1);
        }
    }
    return .{ .states = seen.count(), .transitions = transitions, .crash_outcomes = sink.crash_outcomes, .max_depth = max_depth, .violation = null };
}

fn report(p: Protocol, r: Result) void {
    std.debug.print("tier model {s}: states={d} transitions={d} machine_crash_outcomes={d} depth={d} verdict={s}\n", .{ p.name, r.states, r.transitions, r.crash_outcomes, r.max_depth, if (r.violation) |v| @tagName(v) else "all invariants hold" });
}

// ---------------------------------------------------------------- tests

test "correct protocol: every interleaving holds every invariant" {
    const r = try explore(testing.allocator, correct);
    report(correct, r);
    try testing.expectEqual(@as(?Violation, null), r.violation);
    try testing.expect(r.states > 1000);
}

test "state count is deterministic" {
    const x = try explore(testing.allocator, correct);
    const y = try explore(testing.allocator, correct);
    try testing.expectEqual(x.states, y.states);
    try testing.expectEqual(x.transitions, y.transitions);
    try testing.expectEqual(x.crash_outcomes, y.crash_outcomes);
}

test "mutation rejected: wrong copy order" {
    const r = try explore(testing.allocator, wrong_copy_order);
    report(wrong_copy_order, r);
    try testing.expectEqual(@as(?Violation, .generation_not_closed), r.violation);
}

test "mutation rejected: rename before fsync" {
    const r = try explore(testing.allocator, rename_before_fsync);
    report(rename_before_fsync, r);
    try testing.expectEqual(@as(?Violation, .incomplete_generation_named), r.violation);
}

test "mutation rejected: prune before durable" {
    const r = try explore(testing.allocator, prune_before_durable);
    report(prune_before_durable, r);
    try testing.expectEqual(@as(?Violation, .pruned_generation_named), r.violation);
}

test "mutation rejected: no journal repair after a hot crash" {
    const r = try explore(testing.allocator, no_journal_repair);
    report(no_journal_repair, r);
    try testing.expectEqual(@as(?Violation, .journal_gap), r.violation);
}

test "state packing round trips" {
    var s: S = .{ .hist_len = 4, .hist_nodes = 0b1010, .hot_blobs = 15, .hot_pc = .accepted, .jw = 3, .jd = 2, .wb_pc = 12, .gen_h = 4, .f_manifest = .synced, .rename_pending = 1, .cur_h = 2, .cur_blobs = 3, .published = 2 };
    const back: S = @bitCast(s.key());
    try testing.expectEqual(s, back);
    s.published = 1;
    try testing.expect(s.key() != back.key());
}

test "replay through the landing path equals the original tree hash" {
    for (0..16) |nodes| for (0..max_landings + 1) |base| for (base..max_landings + 1) |upto| for (0..node_count) |n| {
        const b: u3 = @intCast(base);
        const u: u3 = @intCast(upto);
        try testing.expectEqual(treeHash(@intCast(nodes), u, @intCast(n)), replayedTree(@intCast(nodes), b, u, @intCast(n)));
    };
}

test "a machine crash with nothing unsynced has exactly one outcome" {
    var list: std.ArrayList(S) = .empty;
    defer list.deinit(testing.allocator);
    var sink: Sink = .{ .list = &list, .a = testing.allocator };
    const s: S = .{ .hist_len = 2, .hist_nodes = 0b10, .hot_blobs = 3, .jw = 2, .jd = 2, .cur_h = 1, .cur_blobs = 1 };
    try testing.expectEqual(@as(?Violation, null), try machineCrash(s, &sink));
    try testing.expectEqual(@as(usize, 1), list.items.len);
    try testing.expectEqual(@as(u3, 2), list.items[0].hist_len);
    try testing.expectEqual(@as(u3, 1), list.items[0].cur_h);
}

test "a machine crash loses unsynced journal lines but never the watermark" {
    var list: std.ArrayList(S) = .empty;
    defer list.deinit(testing.allocator);
    var sink: Sink = .{ .list = &list, .a = testing.allocator };
    const s: S = .{ .hist_len = 4, .hist_nodes = 0b0110, .hot_blobs = 15, .jw = 4, .jd = 1, .cur_h = 2, .cur_blobs = 3, .published = 2 };
    try testing.expectEqual(@as(?Violation, null), try machineCrash(s, &sink));
    try testing.expectEqual(@as(usize, 4), list.items.len);
    for (list.items) |t| try testing.expect(t.hist_len >= 2 and t.cur_h == 2);
}
