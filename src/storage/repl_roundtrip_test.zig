//! REPL-0 step R-2: shipped-log round trip over the real kernel (design note REPL-0 sections 3, 4, 10).
//! A appends, snapshots (full, then incremental against it), B bootstraps from a snapshot and imports the tail
//! with log_import. Checked: logs byte-equal; import twice idempotent; shuffled segments converge inside one
//! import and out-of-order separate imports are refused (5, nothing appended); a conflicting segment is 5 and
//! leaves the head and bytes unchanged. Mutation controls must fail (they prove the checks can fail).
//! B opens the snapshot with the legacy rural_grove_open (open_v1 under another node is 11, see repl_probe_test.zig).
const std = @import("std");
const builtin = @import("builtin");
const g = @import("grove_abi");
const abi = g.test_api;
const t = std.testing;
const io = t.io;

const log = "log1";
const CHAIN_BROKEN: i32 = 5;

const Path = struct {
    buf: [4096]u8 = undefined,
    len: usize = 0,
    fn ptr(self: *const Path) [*]const u8 {
        return &self.buf;
    }
};

fn pathOf(tmp: *t.TmpDir, sub: []const u8) !Path {
    var p: Path = .{};
    p.len = try tmp.dir.realPath(io, &p.buf);
    p.buf[p.len] = '/';
    @memcpy(p.buf[p.len + 1 ..][0..sub.len], sub);
    p.len += 1 + sub.len;
    return p;
}

fn append(e: *abi.Handle, i: u32, tag: u8) !void {
    var buf: abi.Buffer = .{};
    var body: [32]u8 = undefined;
    const b = try std.fmt.bufPrint(&body, "{{\"n\":{d},\"w\":\"{c}\"}}", .{ i, tag });
    try t.expectEqual(@as(i32, 0), abi.append(e, log, log.len, "put", 3, "2026-12-04T00:00:00Z", 20, b.ptr, b.len, &buf));
    abi.free(buf);
}

fn headOf(e: *abi.Handle) !u64 {
    var h: u64 = 0;
    try t.expectEqual(@as(i32, 0), abi.head(e, log, log.len, &h));
    return h;
}

/// Records from..from+limit-1, owned by the caller.
fn readOwned(e: *abi.Handle, from: u64, limit: u64) ![]u8 {
    var b: abi.Buffer = .{};
    try t.expectEqual(@as(i32, 0), abi.read(e, log, log.len, from, limit, &b));
    defer abi.free(b);
    if (b.ptr == null) return try t.allocator.alloc(u8, 0);
    return try t.allocator.dupe(u8, b.ptr.?[0..b.len]);
}

fn importRc(e: *abi.Handle, data: []const u8, head: *u64) i32 {
    return abi.import(e, log, log.len, data.ptr, data.len, head);
}

fn snapshot(e: *abi.Handle, dest: Path, base: ?Path) !void {
    var man: abi.Buffer = .{};
    defer abi.free(man);
    if (base) |bp| {
        try t.expectEqual(@as(i32, 0), abi.snapshot(e, &dest.buf, dest.len, &bp.buf, bp.len, 1, &man));
    } else {
        try t.expectEqual(@as(i32, 0), abi.snapshot(e, &dest.buf, dest.len, null, 0, 0, &man));
    }
}

fn openLegacy(p: Path) !*abi.Handle {
    var e: ?*abi.Handle = null;
    try t.expectEqual(@as(i32, 0), abi.open(&p.buf, p.len, &e));
    return e.?;
}

/// Compares two byte logs; a difference is an error (the mutation control expects exactly that).
fn requireEqual(a: []const u8, b: []const u8) !void {
    if (!std.mem.eql(u8, a, b)) return error.LogsDiffer;
}

const Fixture = struct {
    tmp: t.TmpDir,
    a: *abi.Handle,
    b: *abi.Handle,
    snap1: Path,
    snap2: Path,
    pre: u64 = 5,
    total: u64 = 12,

    /// A owns log1 with 5 records, snapshot s1 (full) -> B opens s1. A then appends 7 more and takes an
    /// incremental snapshot s2 against s1.
    fn init() !Fixture {
        var f: Fixture = undefined;
        f.tmp = t.tmpDir(.{});
        errdefer f.tmp.cleanup();
        f.pre = 5;
        f.total = 12;
        const ap = try pathOf(&f.tmp, "A");
        try f.tmp.dir.createDir(io, "A", .default_dir);
        var ea: ?*abi.Handle = null;
        try t.expectEqual(@as(i32, 0), abi.openV1(&ap.buf, ap.len, "nodeA", 5, &ea));
        f.a = ea.?;
        errdefer abi.close(f.a);
        for (0..5) |i| try append(f.a, @intCast(i), 'A');
        f.snap1 = try pathOf(&f.tmp, "snap1");
        try snapshot(f.a, f.snap1, null);
        for (5..12) |i| try append(f.a, @intCast(i), 'A');
        f.snap2 = try pathOf(&f.tmp, "snap2");
        try snapshot(f.a, f.snap2, f.snap1);
        f.b = try openLegacy(f.snap1);
        return f;
    }
    fn deinit(f: *Fixture) void {
        abi.close(f.b);
        abi.close(f.a);
        f.tmp.cleanup();
    }
};

test "R-2 round trip: incremental snapshot opens with the full log, B imports the tail, logs byte-equal" {
    if (!abi.v1 or builtin.os.tag != .linux) return error.SkipZigTest;
    var f = try Fixture.init();
    defer f.deinit();
    // The incremental snapshot is a complete store: all 12 records.
    const s2 = try openLegacy(f.snap2);
    defer abi.close(s2);
    try t.expectEqual(f.total, try headOf(s2));
    // B (bootstrapped from s1) is at 5, A at 12.
    try t.expectEqual(f.pre, try headOf(f.b));
    // Pull per spec section 3: from = h (the link record) with limit L+1.
    const tail = try readOwned(f.a, f.pre, 100);
    defer t.allocator.free(tail);
    var h: u64 = 0;
    try t.expectEqual(@as(i32, 0), importRc(f.b, tail, &h));
    try t.expectEqual(f.total, h);
    const a_all = try readOwned(f.a, 1, 1000);
    defer t.allocator.free(a_all);
    const b_all = try readOwned(f.b, 1, 1000);
    defer t.allocator.free(b_all);
    try requireEqual(a_all, b_all);
    // The snapshot s2 agrees with A too (G1: every holder is a prefix, here equal).
    const s2_all = try readOwned(s2, 1, 1000);
    defer t.allocator.free(s2_all);
    try requireEqual(a_all, s2_all);
}

test "R-2 idempotent: the same segment twice, an empty pull and a pure overlap leave head and bytes unchanged" {
    if (!abi.v1 or builtin.os.tag != .linux) return error.SkipZigTest;
    var f = try Fixture.init();
    defer f.deinit();
    const tail = try readOwned(f.a, f.pre, 100);
    defer t.allocator.free(tail);
    var h: u64 = 0;
    try t.expectEqual(@as(i32, 0), importRc(f.b, tail, &h));
    const once = try readOwned(f.b, 1, 1000);
    defer t.allocator.free(once);
    try t.expectEqual(@as(i32, 0), importRc(f.b, tail, &h));
    try t.expectEqual(f.total, h);
    // Fully overlapping older segment (records 2..8) is also a no-op.
    const mid = try readOwned(f.a, 2, 7);
    defer t.allocator.free(mid);
    try t.expectEqual(@as(i32, 0), importRc(f.b, mid, &h));
    try t.expectEqual(f.total, h);
    // Empty pull: nothing to import.
    try t.expectEqual(@as(i32, 0), importRc(f.b, "", &h));
    try t.expectEqual(f.total, h);
    const twice = try readOwned(f.b, 1, 1000);
    defer t.allocator.free(twice);
    try requireEqual(once, twice);
}

test "R-2 shuffled: reversed records inside one import converge; out-of-order separate imports are refused with nothing appended" {
    if (!abi.v1 or builtin.os.tag != .linux) return error.SkipZigTest;
    var f = try Fixture.init();
    defer f.deinit();
    var segs: [7][]u8 = undefined;
    for (0..7) |i| segs[i] = try readOwned(f.a, f.pre + 1 + i, 1);
    defer for (segs) |s| t.allocator.free(s);
    // Out of order, separate imports: record 12 first leaves a gap -> CHAIN_BROKEN, nothing appended.
    var h: u64 = 0;
    try t.expectEqual(CHAIN_BROKEN, importRc(f.b, segs[6], &h));
    try t.expectEqual(f.pre, try headOf(f.b));
    try t.expectEqual(CHAIN_BROKEN, importRc(f.b, segs[2], &h));
    try t.expectEqual(f.pre, try headOf(f.b));
    // Reversed order concatenated into one segment: the import sorts, so it converges.
    var cat: std.ArrayList(u8) = .empty;
    defer cat.deinit(t.allocator);
    var i: usize = 7;
    while (i > 0) : (i -= 1) try cat.appendSlice(t.allocator, segs[i - 1]);
    try t.expectEqual(@as(i32, 0), importRc(f.b, cat.items, &h));
    try t.expectEqual(f.total, h);
    const a_all = try readOwned(f.a, 1, 1000);
    defer t.allocator.free(a_all);
    const b_all = try readOwned(f.b, 1, 1000);
    defer t.allocator.free(b_all);
    try requireEqual(a_all, b_all);
}

test "R-2 conflict: a second writer's segment at the same seq is CHAIN_BROKEN (5), head and bytes unchanged" {
    if (!abi.v1 or builtin.os.tag != .linux) return error.SkipZigTest;
    var f = try Fixture.init();
    defer f.deinit();
    // B catches up to 12 from the legitimate owner.
    var h: u64 = 0;
    const tail = try readOwned(f.a, f.pre, 100);
    defer t.allocator.free(tail);
    try t.expectEqual(@as(i32, 0), importRc(f.b, tail, &h));
    try t.expectEqual(f.total, h);
    // C = second writer, opened from the incremental snapshot s2 (head 12). A and C each append a
    // DIFFERENT record at seq 13 (the misconfiguration of REPL-0 section 5, case 4).
    const snap3 = try pathOf(&f.tmp, "snap3");
    try snapshot(f.a, snap3, null); // head 12, for the follower D that will only ever see C
    const c = try openLegacy(f.snap2);
    defer abi.close(c);
    try append(c, 12, 'C');
    try append(f.a, 12, 'A');
    const c_seg = try readOwned(c, f.total, 100); // link record 12 + C's 13
    defer t.allocator.free(c_seg);
    const a_seg = try readOwned(f.a, f.total, 100);
    defer t.allocator.free(a_seg);
    try t.expect(!std.mem.eql(u8, c_seg, a_seg));
    // B follows A to 13.
    try t.expectEqual(@as(i32, 0), importRc(f.b, a_seg, &h));
    try t.expectEqual(f.total + 1, h);
    const before = try readOwned(f.b, 1, 1000);
    defer t.allocator.free(before);
    // C's segment differs at seq 13: refused, nothing appended.
    try t.expectEqual(CHAIN_BROKEN, importRc(f.b, c_seg, &h));
    try t.expectEqual(f.total + 1, try headOf(f.b));
    const after = try readOwned(f.b, 1, 1000);
    defer t.allocator.free(after);
    try requireEqual(before, after);
    // A follower that only ever saw C is told nothing: detected only when a pull crosses it.
    const d = try openLegacy(snap3);
    defer abi.close(d);
    const c_tail = try readOwned(c, f.total, 100);
    defer t.allocator.free(c_tail);
    try t.expectEqual(@as(i32, 0), importRc(d, c_tail, &h));
    try t.expectEqual(f.total + 1, h);
}

test "R-2 mutation controls: the checks above must fail when the property is broken" {
    if (!abi.v1 or builtin.os.tag != .linux) return error.SkipZigTest;
    var f = try Fixture.init();
    defer f.deinit();
    const tail = try readOwned(f.a, f.pre, 100);
    defer t.allocator.free(tail);
    var h: u64 = 0;
    try t.expectEqual(@as(i32, 0), importRc(f.b, tail, &h));
    const a_all = try readOwned(f.a, 1, 1000);
    defer t.allocator.free(a_all);
    const b_all = try readOwned(f.b, 1, 1000);
    defer t.allocator.free(b_all);
    try requireEqual(a_all, b_all);
    // Mutation 1: flip one byte of B's copy; the byte-equality check must reject it.
    const mutated = try t.allocator.dupe(u8, b_all);
    defer t.allocator.free(mutated);
    mutated[mutated.len / 2] ^= 1;
    try t.expectError(error.LogsDiffer, requireEqual(a_all, mutated));
    // Mutation 2: a truncated copy must be rejected too.
    try t.expectError(error.LogsDiffer, requireEqual(a_all, b_all[0 .. b_all.len - 1]));
    // Mutation 3: corrupt one record byte inside the shipped tail: import must refuse (5) and not change the head.
    var g2 = try Fixture.init();
    defer g2.deinit();
    const bad = try t.allocator.dupe(u8, tail);
    defer t.allocator.free(bad);
    bad[bad.len / 2] ^= 1;
    try t.expect(importRc(g2.b, bad, &h) != 0);
    try t.expectEqual(g2.pre, try headOf(g2.b));
    // Mutation 4: asserting success of a conflicting import fails (the expectation that 5 is returned is not vacuous).
    try t.expectError(error.TestExpectedEqual, t.expectEqual(@as(i32, 0), importRc(g2.b, bad, &h)));
}
