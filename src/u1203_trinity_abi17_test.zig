//! Real-code side of the ABI 1.7 models
//! (RS-05 reclamation, RS-06 snapshot, RS-07 streaming put, RS-09 upgrade-copy).
//!
//! S-07 stream vectors: the prediction table below is printed by spec/bend2/stream/Vectors.bend;
//!   spec/bend2/run.sh diffs it against this file. Each row runs one RS-07 stream on a fresh
//!   writer handle with grove_fault_io injecting the listed chunk faults, then reads the object.
//! Holes (spec/README.md H-09..H-11, all fixed): each test asserts the
//!   fixed behaviour; it failed on the code before the fix (see spec/README.md).
const std = @import("std");
const abi = @import("grove_abi.zig").test_api;
const faultio = @import("storage/grove_fault_io.zig");
const t = std.testing;
const io = t.io;

const node = "local";

test {
    _ = @import("u1203_rs11_stats_test.zig"); // RS-11 evidence
}

// BEGIN VECTORS (spec/bend2/stream/Vectors.bend)
const vectors =
    \\S AAAA BB | finish=0 read=0 bytes=AAAABB
    \\S AAAA ! BB | finish=0 read=0 bytes=AAAABB
    \\S !AAAA BB | finish=0 read=0 bytes=BB
    \\S AAAAAAAA !CC DD | finish=0 read=0 bytes=AAAAAAAADD
    \\S !AAAAAAAA BB | finish=0 read=0 bytes=BB
    \\S !AAAAAA BBB CC | finish=0 read=0 bytes=BBBCC
    \\S AA !BBBBBB C | finish=0 read=0 bytes=AAC
;
// END VECTORS

const Path = struct { buf: [4096]u8 = undefined, len: usize = 0 };

fn openWriter(tmp: *t.TmpDir, p: *Path) !*abi.Handle {
    p.len = try tmp.dir.realPath(io, &p.buf);
    var h: ?*abi.Handle = null;
    try t.expectEqual(@as(i32, 0), abi.openV1(&p.buf, p.len, node, node.len, &h));
    return h.?;
}

/// Fails the next `metadata_write` visit with a short write (a strict prefix reaches the
/// file, then EIO), the same action grove_fault_io uses for every other write point.
const ShortWrite = struct {
    armed: bool = false,
    fn visit(ctx: *const anyopaque, point: faultio.Point, ordinal: u64) faultio.Action {
        _ = ordinal;
        const self: *ShortWrite = @ptrCast(@alignCast(@constCast(ctx)));
        if (self.armed and point == .metadata_write) {
            self.armed = false;
            return .short_write;
        }
        return .proceed;
    }
};

const Outcome = struct { finish: i32, read: i32, bytes: [64]u8 = undefined, len: usize = 0 };

/// One RS-07 stream: tokens are chunks; a leading `!` makes that chunk's write a short
/// write; a lone `!` is an empty chunk. The caller keeps going after a failed chunk
/// (RS-07 does not say a failed chunk ends the stream).
fn runStream(e: *abi.Handle, tokens: []const []const u8) !Outcome {
    var fault: ShortWrite = .{};
    e.arena.fault = .{ .context = &fault, .callback = ShortWrite.visit };
    defer e.arena.fault = .{};
    var p: ?*abi.Put = null;
    try t.expectEqual(@as(i32, 0), abi.putBegin(e, &p));
    for (tokens) |tok| {
        var chunk = tok;
        if (chunk.len > 0 and chunk[0] == '!') {
            chunk = chunk[1..];
            fault.armed = chunk.len > 0;
        }
        const rc = abi.putChunk(p.?, chunk.ptr, chunk.len);
        try t.expectEqual(fault.armed, false);
        _ = rc;
    }
    var hash: [34]u8 = undefined;
    var out: Outcome = .{ .finish = abi.putFinish(p.?, &hash), .read = -1 };
    if (out.finish != 0) return out;
    var buf: abi.Buffer = .{};
    out.read = abi.arenaGet(e, &hash, 1, 0, 0, &buf);
    if (out.read == 0) {
        defer abi.free(buf);
        out.len = @min(buf.len, out.bytes.len);
        @memcpy(out.bytes[0..out.len], buf.ptr.?[0..out.len]);
    }
    return out;
}

test "S-07 stream vectors (spec/bend2/stream): real RS-07 equals the prediction table" {
    if (!abi.v1) return;
    var lines = std.mem.splitScalar(u8, vectors, '\n');
    var rows: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const bar = std.mem.indexOf(u8, line, " | ").?;
        var toks: [8][]const u8 = undefined;
        var n: usize = 0;
        var it = std.mem.tokenizeScalar(u8, line[2..bar], ' ');
        while (it.next()) |tok| : (n += 1) toks[n] = if (std.mem.eql(u8, tok, "!")) "!" else tok;
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        var p: Path = .{};
        const e = try openWriter(&tmp, &p);
        defer abi.close(e);
        const got = try runStream(e, toks[0..n]);
        var want_buf: [128]u8 = undefined;
        const got_line = try std.fmt.bufPrint(&want_buf, "finish={d} read={d} bytes={s}", .{ got.finish, got.read, if (got.read == 0) got.bytes[0..got.len] else "-" });
        t.expectEqualStrings(line[bar + 3 ..], got_line) catch |err| {
            std.debug.print("S-07 row `{s}`: real `{s}`\n", .{ line, got_line });
            return err;
        };
        rows += 1;
    }
    try t.expectEqual(@as(usize, 7), rows);
}

// ---- H-09 RS-07 (FIXED): a failed chunk leaves partial bytes in the temp file; the stream goes
// on, so `finish` must publish exactly the accepted chunks (it truncates the temp to `size`).
test "H-09: short write then continue; finish publishes only the accepted bytes" {
    if (!abi.v1) return;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var p: Path = .{};
    const e = try openWriter(&tmp, &p);
    defer abi.close(e);
    const got = try runStream(e, &.{ "!AAAAAAAA", "BB" });
    // Was (hole): finish = 0 and arena_get = 10 (CORRUPT), the file held "BBAA".
    try t.expectEqual(@as(i32, 0), got.finish);
    try t.expectEqual(@as(i32, 0), got.read);
    try t.expectEqualStrings("BB", got.bytes[0..got.len]);
}

// ---- H-10 RS-05 (FIXED): plan, then an acknowledged put of the same bytes (dedup: nothing is
// written); the put revokes the pending request, so apply of the old plan hash is refused.
test "H-10: arena_put acknowledged between plan and apply revokes the plan" {
    if (!abi.v1) return;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var p: Path = .{};
    const e = try openWriter(&tmp, &p);
    defer abi.close(e);
    const bytes = "grove blob reused by a new tree";
    var addr: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), abi.arenaPut(e, bytes, bytes.len, &addr));
    var plan: abi.Buffer = .{};
    var plan_hash: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), abi.reclaimPlan(e, 1, &addr, 1, &plan, &plan_hash));
    abi.free(plan);
    // The embedder (another grove thread, content dedup) stores the same bytes again: OK.
    var again: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), abi.arenaPut(e, bytes, bytes.len, &again));
    try t.expectEqualSlices(u8, &addr, &again);
    var report: abi.Buffer = .{};
    const applied = abi.reclaimApply(e, &plan_hash, &report);
    abi.free(report);
    var got: abi.Buffer = .{};
    const read = abi.arenaGet(e, &addr, 1, 0, 0, &got);
    if (read == 0) abi.free(got);
    // Was (hole): apply = 0 and the acknowledged object was gone (arena_get = 1 NOT_FOUND).
    try t.expectEqual(@as(i32, 6), applied);
    try t.expectEqual(@as(i32, 0), read);
}

// H-10, the other put paths (sealed put, stream finish) revoke the same way (TLA+ RePut_Revoke).
test "H-10: stream finish of a planned address revokes the plan" {
    if (!abi.v1) return;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var p: Path = .{};
    const e = try openWriter(&tmp, &p);
    defer abi.close(e);
    var addr: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), abi.arenaPut(e, "AAAABB", 6, &addr));
    var plan: abi.Buffer = .{};
    var plan_hash: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), abi.reclaimPlan(e, 1, &addr, 1, &plan, &plan_hash));
    abi.free(plan);
    const got = try runStream(e, &.{ "AAAA", "BB" });
    try t.expectEqual(@as(i32, 0), got.finish);
    var report: abi.Buffer = .{};
    const applied = abi.reclaimApply(e, &plan_hash, &report);
    if (applied == 0) abi.free(report);
    try t.expectEqual(@as(i32, 6), applied);
    var c: i32 = -1;
    try t.expectEqual(@as(i32, 0), abi.arenaCollected(e, &addr, &c));
    try t.expectEqual(@as(i32, 0), c);
}

// ---- H-11 RS-05 (FIXED): a COLLECTED ledger created by this apply has its directory entry
// fsynced (root fsync) before the first unlink, on every apply (TLA+ RuralReclaim_Code_PosixDirs). The
// order is read from the test-only step trace in reclaimApply (see spec/README.md).
test "H-11: first apply fsyncs the root after creating COLLECTED and before the first unlink" {
    if (!abi.v1) return;
    const g = @import("grove_abi.zig");
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var p: Path = .{};
    const e = try openWriter(&tmp, &p);
    defer abi.close(e);
    var trace: g.ReclaimTrace = .{};
    g.reclaim_test_trace = &trace;
    defer g.reclaim_test_trace = null;
    for ([_][]const u8{ "first", "second" }) |round| {
        trace.len = 0;
        var addr: [34]u8 = undefined;
        try t.expectEqual(@as(i32, 0), abi.arenaPut(e, round.ptr, round.len, &addr));
        var plan: abi.Buffer = .{};
        var h: [34]u8 = undefined;
        try t.expectEqual(@as(i32, 0), abi.reclaimPlan(e, 1, &addr, 1, &plan, &h));
        abi.free(plan);
        var r: abi.Buffer = .{};
        try t.expectEqual(@as(i32, 0), abi.reclaimApply(e, &h, &r));
        abi.free(r);
        const steps = trace.steps[0..trace.len];
        const unlink = std.mem.indexOfScalar(g.ReclaimStep, steps, .unlink).?;
        const created = std.mem.indexOfScalar(g.ReclaimStep, steps, .ledger_created) != null;
        // Was (hole): ledger_created, ledger_sync, unlink, shard_sync, root_sync.
        if (std.mem.eql(u8, round, "first")) {
            try t.expect(created);
            try t.expect(std.mem.indexOfScalar(g.ReclaimStep, steps[0..unlink], .root_sync) != null);
        } else {
            // The ledger exists: the root is still fsynced before the unlink (H-11 follow-up:
            // the existing entry may come from an apply that failed before its root fsync).
            try t.expect(!created);
            try t.expect(std.mem.indexOfScalar(g.ReclaimStep, steps[0..unlink], .root_sync) != null);
        }
        try t.expect(std.mem.indexOfScalar(g.ReclaimStep, steps[0..unlink], .ledger_sync) != null);
    }
}

// ---- H-11 follow-up: an earlier apply created COLLECTED and then
// failed (ledger.sync/syncDir error, or the process died) before its root fsync, so the ledger's
// directory entry is not durable. The next apply finds the ledger (PathAlreadyExists) and must still
// fsync the root before its first unlink. The leftover is the empty COLLECTED that earlier apply left.
test "H-11 follow-up: apply after an earlier apply created COLLECTED and failed still fsyncs the root before the first unlink" {
    if (!abi.v1) return;
    const g = @import("grove_abi.zig");
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var p: Path = .{};
    const e = try openWriter(&tmp, &p);
    defer abi.close(e);
    // State an apply leaves when it dies right after the exclusive create (no root fsync yet).
    const left = try tmp.dir.createFile(io, g.collected_ledger, .{ .exclusive = true });
    left.close(io);
    var trace: g.ReclaimTrace = .{};
    g.reclaim_test_trace = &trace;
    defer g.reclaim_test_trace = null;
    var addr: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), abi.arenaPut(e, "leftover", 8, &addr));
    var plan: abi.Buffer = .{};
    var h: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), abi.reclaimPlan(e, 1, &addr, 1, &plan, &h));
    abi.free(plan);
    var r: abi.Buffer = .{};
    try t.expectEqual(@as(i32, 0), abi.reclaimApply(e, &h, &r));
    abi.free(r);
    const steps = trace.steps[0..trace.len];
    const unlink = std.mem.indexOfScalar(g.ReclaimStep, steps, .unlink).?;
    try t.expect(std.mem.indexOfScalar(g.ReclaimStep, steps, .ledger_created) == null);
    // Was (hole): ledger_sync, unlink, shard_sync, root_sync (no root fsync before the unlink).
    try t.expect(std.mem.indexOfScalar(g.ReclaimStep, steps[0..unlink], .root_sync) != null);
    var c: i32 = -1;
    try t.expectEqual(@as(i32, 0), abi.arenaCollected(e, &addr, &c));
    try t.expectEqual(@as(i32, 1), c);
}

// ---- RS-05 green property (TLA+ RuralReclaim Steady): no put in between -> collected, ledger answers 1.
test "RS-05 property: apply of a fresh plan collects, arena_collected = 1, re-put stores again" {
    if (!abi.v1) return;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var p: Path = .{};
    const e = try openWriter(&tmp, &p);
    defer abi.close(e);
    var addr: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), abi.arenaPut(e, "dead", 4, &addr));
    var plan: abi.Buffer = .{};
    var h: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), abi.reclaimPlan(e, 1, &addr, 1, &plan, &h));
    abi.free(plan);
    var r: abi.Buffer = .{};
    try t.expectEqual(@as(i32, 0), abi.reclaimApply(e, &h, &r));
    abi.free(r);
    var c: i32 = -1;
    try t.expectEqual(@as(i32, 0), abi.arenaCollected(e, &addr, &c));
    try t.expectEqual(@as(i32, 1), c);
    try t.expectEqual(@as(i32, 0), abi.arenaPut(e, "dead", 4, &addr));
    try t.expectEqual(@as(i32, 0), abi.arenaCollected(e, &addr, &c));
    try t.expectEqual(@as(i32, 0), c);
}
