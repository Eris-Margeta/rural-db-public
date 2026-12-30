//! Property tests over the real ABI 1.6 code paths
//! with fault injection (grove_fault_io), the real-code side of spec/bend2/abi16.
//!
//! B-06 stats/notify vectors: the prediction table below is printed by
//!   spec/bend2/abi16/Vectors.bend; spec/bend2/run.sh diffs it against this file. Each row runs on a
//!   fresh writer handle (after a warm-up CAS that does the first fold, then reopen), and RS-11
//!   counters + the RS-04 generation must equal the prediction exactly.
//! Faults (spec/README.md): H-04..H-08 are repaired. Each test asserts
//!   the fixed behaviour and says what it was before.
const std = @import("std");
const builtin = @import("builtin");
const abi = @import("grove_abi.zig").test_api;
const CasOp = @import("grove_abi.zig").CasOp;
const format = @import("storage/grove_format.zig");
const receipt_log = @import("storage/receipt_log.zig");
const t = std.testing;
const a = t.allocator;
const io = t.io;

const node = "local";

// BEGIN VECTORS (spec/bend2/abi16/Vectors.bend)
const vectors =
    \\V c6 c9 c6 | notify=3 heads=267 cas=3 cas_all=0 max=91 unknown=0
    \\V a8x3 w7 c12 | notify=3 heads=274 cas=2 cas_all=1 max=180 unknown=0
    \\V w6 w6 c6 | notify=3 heads=88 cas=3 cas_all=0 max=88 unknown=0
    \\V s10 c10 | notify=2 heads=184 cas=2 cas_all=0 max=92 unknown=0
    \\V a512x16 c512 | notify=2 heads=9423 cas=1 cas_all=1 max=8829 unknown=0
    \\V a6x2 s6 a6x2 w6 | notify=4 heads=350 cas=2 cas_all=2 max=131 unknown=0
;
// END VECTORS

const Path = struct { buf: [4096]u8 = undefined, len: usize = 0 };

fn tmpPath(tmp: *t.TmpDir, p: *Path) !void {
    p.len = try tmp.dir.realPath(io, &p.buf);
}

fn openWriter(p: *const Path) !*abi.Handle {
    var h: ?*abi.Handle = null;
    try t.expectEqual(@as(i32, 0), abi.openV1(&p.buf, p.len, node, node.len, &h));
    return h.?;
}

/// A valid sha256 multihash (0x12 0x20 + digest) whose digest bytes are all `tag`.
fn value(tag: u8) [34]u8 {
    var v: [34]u8 = @splat(tag);
    v[0] = 0x12;
    v[1] = 0x20;
    return v;
}

fn key(buf: []u8, len: usize, ev: usize, i: usize) []const u8 {
    const k = buf[0..len];
    @memset(k, 'x');
    _ = std.fmt.bufPrint(k, "{d}-{d}-", .{ ev, i }) catch unreachable;
    return k;
}

fn casNew(e: *abi.Handle, k: []const u8, v: u8) i32 {
    var has: i32 = 0;
    var cur: [34]u8 = undefined;
    return abi.cas(e, k.ptr, k.len, null, &value(v), &has, &cur);
}

fn getKey(e: *abi.Handle, k: []const u8) !?u8 {
    var found: i32 = 0;
    var out: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), abi.get(e, k.ptr, k.len, &found, &out));
    return if (found != 0) out[2] else null;
}

fn json(e: *abi.Handle, report: bool) !std.json.Parsed(std.json.Value) {
    var buf: abi.Buffer = .{};
    const rc = if (report) abi.openReport(e, &buf) else abi.stats(e, 0, &buf);
    try t.expectEqual(@as(i32, 0), rc);
    defer abi.free(buf);
    return std.json.parseFromSlice(std.json.Value, a, buf.ptr.?[0..buf.len], .{ .allocate = .alloc_always });
}

fn int(v: std.json.Value, path: []const []const u8) i64 {
    var cur = v;
    for (path) |name| cur = cur.object.get(name).?;
    return cur.integer;
}

fn generation(e: *abi.Handle) !u64 {
    var g: u64 = 0;
    try t.expectEqual(@as(i32, 0), abi.notifyDrain(e, &g));
    return g;
}

/// Fails the first visit of `point` with `action`; optional reader peek at that moment (H-05).
const Fault = struct {
    point: format.FaultPoint,
    action: format.FaultAction,
    fired: bool = false,
    peek: ?*const Path = null,
    peek_key: []const u8 = "",
    peeked: ?u8 = null,
    peek_rc: i32 = -1,

    fn visit(raw: *anyopaque, point: format.FaultPoint, ordinal: u64) format.FaultAction {
        const self: *Fault = @ptrCast(@alignCast(raw));
        if (point != self.point or ordinal != 1) return .proceed;
        self.fired = true;
        if (self.peek) |p| {
            var r: ?*abi.Handle = null;
            self.peek_rc = abi.openRead(&p.buf, p.len, &r);
            if (r) |reader| {
                defer abi.close(reader);
                var found: i32 = 0;
                var out: [34]u8 = undefined;
                if (abi.get(reader, self.peek_key.ptr, self.peek_key.len, &found, &out) == 0 and found != 0) self.peeked = out[2];
            }
        }
        return self.action;
    }
};

fn withFault(e: *abi.Handle, f: *Fault, hook: *format.FaultHook) void {
    hook.* = .{ .context = f, .visit = Fault.visit };
    e.durable.?.fault.attach(format, hook);
}

fn clearFault(e: *abi.Handle) void {
    e.durable.?.fault = .{};
}

fn runVector(events: []const u8, expect: []const u8) !void {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var p: Path = .{};
    try tmpPath(&tmp, &p);
    {
        // Warm-up: the first journaled CAS folds (RHEADS03 gen 1 + journal); not part of the row.
        const w = try openWriter(&p);
        defer abi.close(w);
        try t.expectEqual(@as(i32, 0), casNew(w, "warm", 1));
    }
    const e = try openWriter(&p);
    defer abi.close(e);
    const g0 = try generation(e);
    var kb: [512]u8 = undefined;
    var it = std.mem.tokenizeScalar(u8, events, ' ');
    var ev: usize = 0;
    while (it.next()) |tok| : (ev += 1) {
        switch (tok[0]) {
            'c' => {
                const len = try std.fmt.parseInt(usize, tok[1..], 10);
                try t.expectEqual(@as(i32, 0), casNew(e, key(&kb, len, ev, 0), 2));
            },
            'w', 's' => {
                const len = try std.fmt.parseInt(usize, tok[1..], 10);
                var f: Fault = .{ .point = if (tok[0] == 'w') .metadata_write else .metadata_sync, .action = if (tok[0] == 'w') .no_space else .sync_failure };
                var hook: format.FaultHook = undefined;
                withFault(e, &f, &hook);
                defer clearFault(e);
                const k = key(&kb, len, ev, 0);
                try t.expect(casNew(e, k, 3) != 0);
                try t.expect(f.fired);
                try t.expectEqual(@as(?u8, null), try getKey(e, k)); // plain error: nothing published
            },
            'a' => {
                const x = std.mem.indexOfScalar(u8, tok, 'x').?;
                const len = try std.fmt.parseInt(usize, tok[1..x], 10);
                const n = try std.fmt.parseInt(usize, tok[x + 1 ..], 10);
                var keys: [16][512]u8 = undefined;
                var ops: [16]CasOp = undefined;
                for (0..n) |i| {
                    const k = key(&keys[i], len, ev, i);
                    ops[i] = .{ .key = k.ptr, .key_len = k.len, .has_expected = 0, .expected = @splat(0), .has_new = 1, .new = value(4) };
                }
                var index: u64 = 0;
                var has: i32 = 0;
                var cur: [34]u8 = undefined;
                try t.expectEqual(@as(i32, 0), abi.casAll(e, &ops, n, &index, &has, &cur));
            },
            else => return error.BadVector,
        }
    }
    const s = try json(e, false);
    defer s.deinit();
    const so = s.value.object.get("since_open").?;
    var got_buf: [256]u8 = undefined;
    const got = try std.fmt.bufPrint(&got_buf, "notify={d} heads={d} cas={d} cas_all={d} max={d} unknown={d}", .{
        (try generation(e)) - g0,
        int(so, &.{ "bytes_written", "heads" }),
        int(so, &.{ "calls", "cas" }),
        int(so, &.{ "calls", "cas_all" }),
        int(so, &.{"max_bytes_written_one_cas"}),
        int(so, &.{"outcome_unknown"}),
    });
    errdefer std.debug.print("vector {s}: predicted {s} got {s}\n", .{ events, expect, got });
    try t.expectEqualStrings(expect, got);
}

test "trinity B-06 RS-11/RS-04 counters equal the Bend2 prediction on real CAS paths with faults" {
    if (!abi.v1 or builtin.os.tag != .linux) return error.SkipZigTest;
    var lines = std.mem.tokenizeScalar(u8, vectors, '\n');
    var n: usize = 0;
    while (lines.next()) |line| : (n += 1) {
        const bar = std.mem.indexOf(u8, line, " | ").?;
        try runVector(line[2..bar], line[bar + 3 ..]);
    }
    try t.expect(n >= 6);
}

/// H-04 race seam: the writer folds while the reader is between its heads.bin and
/// heads.journal reads (receipt_log.test_after_base_read).
var h04_writer: ?*abi.Handle = null;
var h04_folds: usize = 0;
fn h04Fold() void {
    const w = h04_writer orelse return;
    h04_writer = null; // once: the retry must see a stable pair
    if (abi.checkpoint(w) == 0) h04_folds += 1;
}

test "trinity H-04 read handle: a fold between the heads.bin and heads.journal reads is retried, not CORRUPT" {
    if (!abi.v1 or builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var p: Path = .{};
    try tmpPath(&tmp, &p);
    const e = try openWriter(&p);
    defer abi.close(e);
    try t.expectEqual(@as(i32, 0), casNew(e, "k1", 1));
    try t.expectEqual(@as(i32, 0), casNew(e, "k2", 2));
    // The reader's loadKeys has read heads.bin (gen g); the writer folds (rural_grove_checkpoint:
    // heads.bin gen g+1, then heads.journal gen g+1); then the reader reads the new journal.
    h04_writer = e;
    h04_folds = 0;
    receipt_log.test_after_base_read = h04Fold;
    defer receipt_log.test_after_base_read = null;
    var r: ?*abi.Handle = null;
    const rc = abi.openRead(&p.buf, p.len, &r);
    receipt_log.test_after_base_read = null;
    defer if (r) |h| abi.close(h);
    try t.expectEqual(@as(usize, 1), h04_folds);
    // H-04 FIXED: RO-5 says CORRUPT only for checksum failure on published state; this store is
    // healthy, so the reader re-reads the pair (TLA Readers_FoldRetry). (Was: rc == 10.)
    try t.expectEqual(@as(i32, 0), rc);
    try t.expectEqual(@as(?u8, 1), try getKey(r.?, "k1"));
    try t.expectEqual(@as(?u8, 2), try getKey(r.?, "k2"));
}

test "trinity H-04 control: a torn (heads.bin, heads.journal) pair at rest is still CORRUPT" {
    if (!abi.v1 or builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var p: Path = .{};
    try tmpPath(&tmp, &p);
    var old_base: []u8 = undefined;
    {
        const e = try openWriter(&p);
        defer abi.close(e);
        try t.expectEqual(@as(i32, 0), casNew(e, "k1", 1));
        try t.expectEqual(@as(i32, 0), casNew(e, "k2", 2));
        old_base = try tmp.dir.readFileAlloc(io, "log/heads.bin", a, .limited(1 << 20));
        try t.expectEqual(@as(i32, 0), abi.checkpoint(e));
    }
    defer a.free(old_base);
    // Unreachable by the fold order (base g+1 is durable before journal g+1): real damage.
    try tmp.dir.writeFile(io, .{ .sub_path = "log/heads.bin", .data = old_base });
    var r: ?*abi.Handle = null;
    const rc = abi.openRead(&p.buf, p.len, &r);
    if (r) |h| abi.close(h);
    try t.expectEqual(@as(i32, 10), rc);
}

test "trinity H-05 read handle never serves a CAS value that the writer then refuses (RO-2)" {
    if (!abi.v1 or builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var p: Path = .{};
    try tmpPath(&tmp, &p);
    const e = try openWriter(&p);
    defer abi.close(e);
    try t.expectEqual(@as(i32, 0), casNew(e, "k0", 1)); // first fold done; journal live
    var f: Fault = .{ .point = .metadata_sync, .action = .sync_failure, .peek = &p, .peek_key = "k1" };
    var hook: format.FaultHook = undefined;
    withFault(e, &f, &hook);
    const rc = casNew(e, "k1", 7); // record written to the page cache, fsync fails, unwind cuts it
    clearFault(e);
    try t.expect(f.fired);
    try t.expectEqual(@as(i32, 0), f.peek_rc);
    try t.expect(rc != 0); // plain error: "nothing was published"
    try t.expectEqual(@as(?u8, null), try getKey(e, "k1"));
    // H-05 FIXED: a read handle opened between the write and the fsync must not serve k1 = 7, a
    // value no writer ever acknowledged (RO-2). It trusts heads.journal only up to the committed
    // end the writer published in NOTIFY after the fsync. (Was: peeked == 7.)
    try t.expectEqual(@as(?u8, null), f.peeked);
    // The acknowledged k0 stays visible to a reader opened after the failed CAS.
    var r: ?*abi.Handle = null;
    try t.expectEqual(@as(i32, 0), abi.openRead(&p.buf, p.len, &r));
    defer abi.close(r.?);
    try t.expectEqual(@as(?u8, 1), try getKey(r.?, "k0"));
    try t.expectEqual(@as(?u8, null), try getKey(r.?, "k1"));
    try t.expectEqual(@as(i32, 0), casNew(e, "k2", 9));
    var g: u64 = 0;
    try t.expectEqual(@as(i32, 0), abi.refresh(r.?, &g));
    try t.expectEqual(@as(?u8, 9), try getKey(r.?, "k2"));
}

test "trinity H-07 open_report reports a truncated heads journal tail (HJ-5, RS-08)" {
    if (!abi.v1 or builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var p: Path = .{};
    try tmpPath(&tmp, &p);
    {
        const e = try openWriter(&p);
        defer abi.close(e);
        try t.expectEqual(@as(i32, 0), casNew(e, "k1", 1));
        try t.expectEqual(@as(i32, 0), casNew(e, "k2", 2));
    }
    // A dead writer: the last record (k2, 84 bytes) lost its final 10 bytes.
    const size = (try tmp.dir.statFile(io, "log/heads.journal", .{})).size;
    {
        const f = try tmp.dir.openFile(io, "log/heads.journal", .{ .mode = .read_write });
        defer f.close(io);
        try f.setLength(io, size - 10);
    }
    const e = try openWriter(&p);
    defer abi.close(e);
    try t.expectEqual(@as(?u8, 1), try getKey(e, "k1"));
    try t.expectEqual(@as(?u8, null), try getKey(e, "k2")); // torn tail dropped (never acked)
    const rep = try json(e, true);
    defer rep.deinit();
    // H-07 FIXED: the 74 torn bytes found at open (cut on the next append) are reported. (Was: 0.)
    try t.expectEqual(@as(i64, 74), int(rep.value, &.{"heads_journal_truncated_bytes"}));
    // OR-2: the report describes this open; a later CAS (which cuts the tail) does not change it.
    try t.expectEqual(@as(i32, 0), casNew(e, "k3", 3));
    const again = try json(e, true);
    defer again.deinit();
    try t.expectEqual(@as(i64, 74), int(again.value, &.{"heads_journal_truncated_bytes"}));
    // A read handle repairs nothing: 0 bytes truncated (RS-08), the clean journal needs no recovery.
    var r: ?*abi.Handle = null;
    try t.expectEqual(@as(i32, 0), abi.openRead(&p.buf, p.len, &r));
    defer abi.close(r.?);
    const ro = try json(r.?, true);
    defer ro.deinit();
    try t.expectEqual(@as(i64, 0), int(ro.value, &.{"heads_journal_truncated_bytes"}));
}

test "trinity H-08 read handle open_report needs_recovery is true beside an unacknowledged log tail" {
    if (!abi.v1 or builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var p: Path = .{};
    try tmpPath(&tmp, &p);
    {
        const e = try openWriter(&p);
        defer abi.close(e);
        var rec: abi.Buffer = .{};
        try t.expectEqual(@as(i32, 0), abi.append(e, node, node.len, "t", 1, "2026-11-06T00:00:00Z", 20, "{}", 2, &rec));
        abi.free(rec);
    }
    const seg = "log/local/seg-000001.log";
    const before = (try tmp.dir.statFile(io, seg, .{})).size;
    {
        // Control (OR-3): the clean store reports needs_recovery = false on a read handle.
        const f = try tmp.dir.openFile(io, seg, .{ .mode = .read_write });
        defer f.close(io);
        var r0: ?*abi.Handle = null;
        try t.expectEqual(@as(i32, 0), abi.openRead(&p.buf, p.len, &r0));
        defer abi.close(r0.?);
        const clean = try json(r0.?, true);
        defer clean.deinit();
        try t.expect(!clean.value.object.get("needs_recovery").?.bool);
        try f.writePositionalAll(io, "\x01\x02\x03\x04\x05", before);
    }
    var r: ?*abi.Handle = null;
    try t.expectEqual(@as(i32, 0), abi.openRead(&p.buf, p.len, &r));
    defer abi.close(r.?);
    const rep = try json(r.?, true);
    defer rep.deinit();
    try t.expect(rep.value.object.get("read_only").?.bool);
    // H-08 FIXED: RS-08 says a read handle reports needs_recovery = true when a writer open would
    // repair (a writer open here drops 5 bytes, see the C ABI 1.6 torn-tail test). (Was: false.)
    try t.expect(rep.value.object.get("needs_recovery").?.bool);
    try t.expectEqual(@as(usize, 0), rep.value.object.get("repaired_tails").?.array.items.len);
}

test "trinity H-06 a failed NOTIFY bump is counted in stats and retried, so the wake-up is not lost (NT-1, RS-11)" {
    if (!abi.v1 or builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var p: Path = .{};
    try tmpPath(&tmp, &p);
    var closed = false;
    const e = try openWriter(&p);
    defer if (!closed) abi.close(e);
    try t.expectEqual(@as(i32, 0), casNew(e, "k0", 1));
    var r: ?*abi.Handle = null;
    try t.expectEqual(@as(i32, 0), abi.openRead(&p.buf, p.len, &r));
    defer abi.close(r.?);
    const g_before = try generation(r.?);
    // Fault: the NOTIFY pwrite fails (here: EBADF from a read-only descriptor; EIO/ENOSPC on a
    // real disk). grove_fault_io has no hook on this write, so swap the descriptor.
    const saved = e.notify.?;
    const ro = try tmp.dir.openFile(io, "NOTIFY", .{});
    e.notify = ro;
    const rc = casNew(e, "k1", 2);
    e.notify = saved;
    ro.close(io);
    try t.expectEqual(@as(i32, 0), rc); // acknowledged (NT-3: a bump never fails the call)
    try t.expectEqual(@as(u64, 1), e.notify_failures);
    {
        // H-06 FIXED (a): stats shows the engine's counter. (Was: the constant 0.)
        const s = try json(e, false);
        defer s.deinit();
        try t.expectEqual(@as(i64, 1), int(s.value.object.get("since_open").?, &.{"notify_failures"}));
    }
    // NT-3 forbids failing the acknowledged call, so until the writer's next call the reader is
    // not woken (and, H-05, k1 is not yet published to it): the counted, bounded gap.
    try t.expectEqual(g_before, try generation(r.?));
    // H-06 FIXED (b): the owed bump is retried by the writer's next call that bumps (any
    // mutation, or close). (Was: the wake-up for k1 was lost for good.)
    abi.close(e);
    closed = true;
    try t.expect((try generation(r.?)) > g_before);
    var g: u64 = 0;
    try t.expectEqual(@as(i32, 0), abi.refresh(r.?, &g));
    try t.expectEqual(@as(?u8, 2), try getKey(r.?, "k1"));
}
