//! RS-11 statistics: the evidence design note RS-11 asks for.
//! Runs inside `zig build test-trinity-abi17 -Dgrove-v1=true` (imported by u1203_trinity_abi17_test.zig).
//!
//! - Exactness, bytes: the kernel's `bytes_written` sum equals the bytes the process really wrote
//!   (Linux /proc/self/io `wchar`, counted by the OS, independent of the kernel) over a workload
//!   that calls every writing ABI symbol (put, stream put, cas, cas_all, log_append, checkpoint,
//!   barrier, reclaim). Any write that bypasses the counters shows up as a difference.
//! - Exactness, syncs: per call, the sync delta equals an independent grove_fault_io observer's sync
//!   visits (arena_put, stream put); the kernel's direct sync sites (barrier, reclaim) are pinned exactly.
//! - SC-1: `bytes_written.heads` of a CAS equals the heads bytes measured outside the counters
//!   (wchar delta of that CAS minus its log/arena/index/notify bytes).
//! - SC-2: sum of `space` byte classes = sum of file sizes under the store root, minus lock files
//!   (LOCK, READERS) and the embedder namespace, on a quiescent store.
//! - SC-3: counters never decrease. SC-4: a fenced or read-only handle still answers stats.
//! - Overhead: the fault layer's call log is identical with and without a `stats` reader.
const std = @import("std");
const builtin = @import("builtin");
const g = @import("grove_abi.zig");
const abi = g.test_api;
const faultio = @import("storage/grove_fault_io.zig");
const t = std.testing;
const io = t.io;

const node = "local";
const Path = struct { buf: [4096]u8 = undefined, len: usize = 0 };

fn openWriter(tmp: *t.TmpDir, p: *Path) !*abi.Handle {
    p.len = try tmp.dir.realPath(io, &p.buf);
    var h: ?*abi.Handle = null;
    try t.expectEqual(@as(i32, 0), abi.openV1(&p.buf, p.len, node, node.len, &h));
    return h.?;
}

/// Bytes this process wrote through write(2)/pwrite(2) so far (all threads).
fn wchar() !u64 {
    var buf: [1024]u8 = undefined;
    const f = try std.Io.Dir.cwd().openFile(io, "/proc/self/io", .{});
    defer f.close(io);
    const n = try f.readPositionalAll(io, &buf, 0);
    var it = std.mem.tokenizeAny(u8, buf[0..n], "\n");
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, "wchar: ")) return std.fmt.parseInt(u64, line[7..], 10);
    }
    return error.NoWchar;
}

const Stats = std.json.Parsed(std.json.Value);
fn stats(e: *abi.Handle, flags: u32) !Stats {
    var b: abi.Buffer = .{};
    try t.expectEqual(@as(i32, 0), abi.stats(e, flags, &b));
    defer abi.free(b);
    return std.json.parseFromSlice(std.json.Value, t.allocator, b.ptr.?[0..b.len], .{});
}
fn get(v: std.json.Value, path: []const []const u8) u64 {
    var cur = v;
    for (path) |k| cur = cur.object.get(k) orelse return std.math.maxInt(u64);
    return @intCast(cur.integer);
}
fn written(s: Stats) u64 {
    var sum: u64 = 0;
    var it = s.value.object.get("since_open").?.object.get("bytes_written").?.object.iterator();
    while (it.next()) |kv| sum += @intCast(kv.value_ptr.integer);
    return sum;
}
fn syncs(s: Stats) u64 {
    return get(s.value, &.{ "since_open", "syncs", "file" }) + get(s.value, &.{ "since_open", "syncs", "directory" });
}

/// Every writing ABI symbol once or more. Returns nothing; checks rc only.
fn workload(e: *abi.Handle, round: u8) !void {
    var a1: [34]u8 = undefined;
    var a2: [34]u8 = undefined;
    var name: [16]u8 = undefined;
    const b1 = try std.fmt.bufPrint(&name, "obj-{d}-a", .{round});
    try t.expectEqual(@as(i32, 0), abi.arenaPut(e, b1.ptr, b1.len, &a1));
    var gb: abi.Buffer = .{};
    try t.expectEqual(@as(i32, 0), abi.arenaGet(e, &a1, 1, 0, 0, &gb));
    abi.free(gb);
    // RS-07 stream put (two chunks) and an aborted stream.
    var s: ?*abi.Put = null;
    try t.expectEqual(@as(i32, 0), abi.putBegin(e, &s));
    try t.expectEqual(@as(i32, 0), abi.putChunk(s.?, "stream-", 7));
    try t.expectEqual(@as(i32, 0), abi.putChunk(s.?, &[_]u8{round}, 1));
    try t.expectEqual(@as(i32, 0), abi.putFinish(s.?, &a2));
    var s2: ?*abi.Put = null;
    try t.expectEqual(@as(i32, 0), abi.putBegin(e, &s2));
    try t.expectEqual(@as(i32, 0), abi.putChunk(s2.?, "aborted", 7));
    abi.putAbort(s2);
    // CAS, CAS-all, log append, checkpoint, barrier.
    var key: [16]u8 = undefined;
    const k = try std.fmt.bufPrint(&key, "k{d}", .{round});
    var has: i32 = 0;
    var cur: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), abi.cas(e, k.ptr, k.len, null, &a1, &has, &cur));
    var rec: abi.Buffer = .{};
    try t.expectEqual(@as(i32, 0), abi.append(e, node, node.len, "t", 1, "2026-12-03T00:00:00Z", 20, "{}", 2, &rec));
    abi.free(rec);
    try t.expectEqual(@as(i32, 0), abi.checkpoint(e));
    try t.expectEqual(@as(i32, 0), abi.barrier(e));
    // RS-05: collect a dead object (a2 is named by no key).
    var plan: abi.Buffer = .{};
    var h: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), abi.reclaimPlan(e, 1, &a2, 1, &plan, &h));
    abi.free(plan);
    var r: abi.Buffer = .{};
    try t.expectEqual(@as(i32, 0), abi.reclaimApply(e, &h, &r));
    abi.free(r);
    var c: i32 = -1;
    try t.expectEqual(@as(i32, 0), abi.arenaCollected(e, &a2, &c));
    try t.expectEqual(@as(i32, 1), c);
}

test "RS-11 exactness: bytes_written sum equals the OS-counted bytes written (wchar) over every writing symbol" {
    if (!abi.v1 or builtin.os.tag != .linux) return;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var p: Path = .{};
    const e = try openWriter(&tmp, &p);
    defer abi.close(e);
    const s0 = try stats(e, 0);
    defer s0.deinit();
    const w0 = try wchar();
    try workload(e, 1);
    try workload(e, 2);
    const w1 = try wchar();
    const s1 = try stats(e, 0);
    defer s1.deinit();
    try t.expectEqual(w1 - w0, written(s1) - written(s0));
    try t.expect(get(s1.value, &.{ "since_open", "bytes_written", "notify" }) > 0);
}

/// Independent sync observer: counts every grove_fault_io sync visit (file and directory).
const SyncCount = struct {
    n: u64 = 0,
    log: [512]faultio.Point = undefined,
    len: usize = 0,
    fn visit(ctx: *const anyopaque, point: faultio.Point, ordinal: u64) faultio.Action {
        _ = ordinal;
        const self: *SyncCount = @ptrCast(@alignCast(@constCast(ctx)));
        if (self.len < self.log.len) {
            self.log[self.len] = point;
            self.len += 1;
        }
        if (std.mem.endsWith(u8, @tagName(point), "_sync")) self.n += 1;
        return .proceed;
    }
};

fn delta(a: Stats, b: Stats, path: []const []const u8) u64 {
    return get(b.value, path) - get(a.value, path);
}

test "RS-11 exactness: syncs per call equal an independent count (arena fault link; direct sites pinned)" {
    if (!abi.v1) return;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var p: Path = .{};
    const e = try openWriter(&tmp, &p);
    defer abi.close(e);
    try workload(e, 1); // first reclaim creates COLLECTED; measure steady calls below
    var obs: SyncCount = .{};
    e.arena.fault = .{ .context = &obs, .callback = SyncCount.visit };
    defer e.arena.fault = .{};
    const file = [_][]const u8{ "since_open", "syncs", "file" };
    const dir = [_][]const u8{ "since_open", "syncs", "directory" };
    // arena_put and a stream put do only arena I/O: every sync is a visit on the arena link.
    {
        const s0 = try stats(e, 0);
        defer s0.deinit();
        obs.n = 0;
        var a: [34]u8 = undefined;
        try t.expectEqual(@as(i32, 0), abi.arenaPut(e, "sync-exact", 10, &a));
        var s: ?*abi.Put = null;
        try t.expectEqual(@as(i32, 0), abi.putBegin(e, &s));
        try t.expectEqual(@as(i32, 0), abi.putChunk(s.?, "sync-stream", 11));
        try t.expectEqual(@as(i32, 0), abi.putFinish(s.?, &a));
        const s1 = try stats(e, 0);
        defer s1.deinit();
        try t.expect(obs.n > 0);
        try t.expectEqual(obs.n, syncs(s1) - syncs(s0));
    }
    // barrier: exactly one directory sync (the store root).
    {
        const s0 = try stats(e, 0);
        defer s0.deinit();
        try t.expectEqual(@as(i32, 0), abi.barrier(e));
        const s1 = try stats(e, 0);
        defer s1.deinit();
        try t.expectEqual(@as(u64, 0), delta(s0, s1, &file));
        try t.expectEqual(@as(u64, 1), delta(s0, s1, &dir));
    }
    // reclaim apply of one object on an existing ledger: ledger + root before the unlink (H-11),
    // record sync, shard dir, root = 2 file + 3 directory syncs, 42 ledger bytes (arena class).
    {
        var a: [34]u8 = undefined;
        try t.expectEqual(@as(i32, 0), abi.arenaPut(e, "to-collect", 10, &a));
        var plan: abi.Buffer = .{};
        var h: [34]u8 = undefined;
        try t.expectEqual(@as(i32, 0), abi.reclaimPlan(e, 1, &a, 1, &plan, &h));
        abi.free(plan);
        const s0 = try stats(e, 0);
        defer s0.deinit();
        var r: abi.Buffer = .{};
        try t.expectEqual(@as(i32, 0), abi.reclaimApply(e, &h, &r));
        abi.free(r);
        const s1 = try stats(e, 0);
        defer s1.deinit();
        try t.expectEqual(@as(u64, 2), delta(s0, s1, &file));
        try t.expectEqual(@as(u64, 3), delta(s0, s1, &dir));
        try t.expectEqual(@as(u64, 42), delta(s0, s1, &.{ "since_open", "bytes_written", "arena" }));
    }
}

test "RS-11 SC-1: bytes_written.heads of one CAS equals the heads bytes measured outside the counters" {
    if (!abi.v1 or builtin.os.tag != .linux) return;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var p: Path = .{};
    const e = try openWriter(&tmp, &p);
    defer abi.close(e);
    var a: [34]u8 = undefined;
    try t.expectEqual(@as(i32, 0), abi.arenaPut(e, "v", 1, &a));
    var i: usize = 0;
    while (i < 20) : (i += 1) {
        var key: [16]u8 = undefined;
        const k = try std.fmt.bufPrint(&key, "sc1-{d}", .{i});
        const s0 = try stats(e, 0);
        defer s0.deinit();
        const w0 = try wchar();
        var has: i32 = 0;
        var cur: [34]u8 = undefined;
        try t.expectEqual(@as(i32, 0), abi.cas(e, k.ptr, k.len, null, &a, &has, &cur));
        const w1 = try wchar();
        const s1 = try stats(e, 0);
        defer s1.deinit();
        const heads = get(s1.value, &.{ "since_open", "bytes_written", "heads" }) - get(s0.value, &.{ "since_open", "bytes_written", "heads" });
        const other = written(s1) - written(s0) - heads;
        try t.expect(heads > 0);
        try t.expectEqual(w1 - w0 - other, heads);
        try t.expect(get(s1.value, &.{ "since_open", "max_bytes_written_one_cas" }) >= heads);
    }
}

fn treeBytes(dir: std.Io.Dir, top: bool) !u64 {
    var sum: u64 = 0;
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (top and (std.mem.eql(u8, entry.name, "LOCK") or std.mem.eql(u8, entry.name, "READERS") or std.mem.eql(u8, entry.name, ".embedder"))) continue;
        if (entry.kind == .directory) {
            var sub = try dir.openDir(io, entry.name, .{ .iterate = true });
            defer sub.close(io);
            sum += try treeBytes(sub, false);
        } else if (entry.kind == .file) {
            sum += (try dir.statFile(io, entry.name, .{})).size;
        }
    }
    return sum;
}

test "RS-11 SC-2: space classes sum to the store's file sizes; objects, collected, streams reported" {
    if (!abi.v1) return;
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var p: Path = .{};
    const e = try openWriter(&tmp, &p);
    defer abi.close(e);
    try workload(e, 1);
    try workload(e, 2);
    // An open stream: counted in state.open_put_streams; its temp in temporary_*.
    var s: ?*abi.Put = null;
    try t.expectEqual(@as(i32, 0), abi.putBegin(e, &s));
    try t.expectEqual(@as(i32, 0), abi.putChunk(s.?, "open", 4));
    {
        const st = try stats(e, 1);
        defer st.deinit();
        try t.expectEqual(@as(u64, 1), get(st.value, &.{ "state", "open_put_streams" }));
    }
    abi.putAbort(s);
    const st = try stats(e, 1);
    defer st.deinit();
    try t.expectEqual(@as(u64, 0), get(st.value, &.{ "state", "open_put_streams" }));
    const sp = st.value.object.get("space").?.object;
    var classes: u64 = 0;
    var it = sp.iterator();
    while (it.next()) |kv| {
        if (std.mem.endsWith(u8, kv.key_ptr.*, "_bytes")) classes += @intCast(kv.value_ptr.integer);
    }
    try t.expectEqual(try treeBytes(tmp.dir, true), classes);
    // arena_objects = files in the arena shard directories (counted here independently);
    // the stream object of each round was collected: 2 collected objects.
    var arena = try tmp.dir.openDir(io, "arena", .{ .iterate = true });
    defer arena.close(io);
    var objects: u64 = 0;
    var ai = arena.iterate();
    while (try ai.next(io)) |entry| {
        if (entry.kind != .directory) continue;
        var shard = try arena.openDir(io, entry.name, .{ .iterate = true });
        defer shard.close(io);
        var si = shard.iterate();
        while (try si.next(io)) |f| objects += @intFromBool(f.kind == .file);
    }
    try t.expect(objects >= 2);
    try t.expectEqual(objects, get(st.value, &.{ "space", "arena_objects" }));
    try t.expectEqual(@as(u64, 2), get(st.value, &.{ "space", "collected_objects" }));
    inline for (.{ "arena_bytes", "heads_bytes", "log_bytes", "index_bytes", "retired_bytes", "temporary_bytes", "temporary_files", "ledger_bytes", "other_bytes" }) |key|
        try t.expect(sp.get(key) != null);
}

test "RS-11 SC-3 + call counters: counters never decrease; every ABI 1.7 call is counted, stats is not" {
    if (!abi.v1) return;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var p: Path = .{};
    const e = try openWriter(&tmp, &p);
    defer abi.close(e);
    var prev = try stats(e, 0);
    var round: u8 = 1;
    while (round <= 3) : (round += 1) {
        try workload(e, round);
        const next = try stats(e, 0);
        try monotone(prev.value, next.value);
        prev.deinit();
        prev = next;
    }
    defer prev.deinit();
    const again = try stats(e, 0);
    defer again.deinit();
    try sameCounters(prev.value, again.value); // stats counts nothing
    const c = prev.value.object.get("since_open").?.object.get("calls").?;
    inline for (.{ .{ "arena_put", 3 }, .{ "arena_get", 3 }, .{ "cas", 3 }, .{ "log_append", 3 }, .{ "checkpoint", 3 }, .{ "barrier", 3 }, .{ "arena_put_begin", 6 }, .{ "arena_put_chunk", 9 }, .{ "arena_put_finish", 3 }, .{ "arena_put_abort", 3 }, .{ "reclaim_plan", 3 }, .{ "reclaim_apply", 3 }, .{ "arena_collected", 3 } }) |kv|
        try t.expectEqual(@as(u64, kv[1]), get(c, &.{kv[0]}));
}
fn monotone(a: std.json.Value, b: std.json.Value) !void {
    switch (a) {
        .integer => |x| try t.expect(b.integer >= x),
        .object => |o| {
            var it = o.iterator();
            while (it.next()) |kv| try monotone(kv.value_ptr.*, b.object.get(kv.key_ptr.*).?);
        },
        else => {},
    }
}
fn sameCounters(a: std.json.Value, b: std.json.Value) !void {
    const x = try std.json.Stringify.valueAlloc(t.allocator, a.object.get("since_open").?, .{});
    defer t.allocator.free(x);
    const y = try std.json.Stringify.valueAlloc(t.allocator, b.object.get("since_open").?, .{});
    defer t.allocator.free(y);
    try t.expectEqualStrings(x, y);
}

test "RS-11 SC-4 + read-only: a read handle answers stats with zero write counters and counts its calls" {
    if (!abi.v1) return;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var p: Path = .{};
    const e = try openWriter(&tmp, &p);
    defer abi.close(e);
    try workload(e, 1);
    var r: ?*abi.Handle = null;
    try t.expectEqual(@as(i32, 0), abi.openRead(&p.buf, p.len, &r));
    defer abi.close(r.?);
    try workload(e, 2);
    var gen: u64 = 0;
    try t.expectEqual(@as(i32, 0), abi.refresh(r.?, &gen));
    try t.expectEqual(@as(i32, 0), abi.notifyDrain(r.?, &gen));
    const s = try stats(r.?, 1);
    defer s.deinit();
    try t.expectEqual(@as(u64, 0), written(s));
    try t.expectEqual(@as(u64, 0), syncs(s));
    try t.expectEqual(@as(u64, 1), get(s.value, &.{ "since_open", "calls", "refresh" }));
    try t.expectEqual(@as(u64, 1), get(s.value, &.{ "since_open", "calls", "notify_drain" }));
    try t.expect(get(s.value, &.{ "since_open", "bytes_read", "notify" }) > 0);
}

test "RS-11 overhead: the fault layer's call log is identical with and without a stats reader" {
    if (!abi.v1) return;
    var logs: [2]SyncCount = .{ .{}, .{} };
    for (&logs, 0..) |*obs, with_stats| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        var p: Path = .{};
        const e = try openWriter(&tmp, &p);
        defer abi.close(e);
        e.arena.fault = .{ .context = obs, .callback = SyncCount.visit };
        defer e.arena.fault = .{};
        var round: u8 = 1;
        while (round <= 2) : (round += 1) {
            try workload(e, round);
            if (with_stats == 1) {
                const s = try stats(e, 1);
                s.deinit();
            }
        }
    }
    try t.expect(logs[0].len > 0);
    try t.expectEqualSlices(faultio.Point, logs[0].log[0..logs[0].len], logs[1].log[0..logs[1].len]);
}
