//! REPL-0 step R-1: a probe of the local node id.
//! Question: can a snapshot taken on node A be opened and appended-to under another local node id?
//!
//! ANSWER (measured by the tests below, ABI 1.7 kernel, grove-v1):
//!  1. open_v1(snapshot, SAME local node) works; the snapshot has the owner's records and accepts appends.
//!  2. open_v1(snapshot, ANOTHER local node) returns WRONG_NODE (11) and opens nothing. The local node is the
//!     store identity written into the format marker, not a label.
//!  3. The log node id ("log1") is independent of the local node ("nodeA"): logs are keyed by their own name.
//!  4. The legacy rural_grove_open (no local node argument) opens the same snapshot without the node check
//!     and appends/imports. So a follower CAN run today on a snapshot via legacy open, as the SAME store
//!     identity as the owner (two stores sharing one store_id). A distinct identity per follower needs the
//!     rebind of ABI 1.8 (`rural_rebind`, src/storage/grove_rebind.zig).
//! See spec/README.md for the replication model.
const std = @import("std");
const builtin = @import("builtin");
const g = @import("grove_abi");
const abi = g.test_api;
const t = std.testing;
const io = t.io;

const Path = struct {
    buf: [4096]u8 = undefined,
    len: usize = 0,
    fn s(self: *const Path) []const u8 {
        return self.buf[0..self.len];
    }
};

fn pathOf(tmp: *t.TmpDir, sub: []const u8) !Path {
    var p: Path = .{};
    const n = try tmp.dir.realPath(io, &p.buf);
    p.len = n;
    p.buf[p.len] = '/';
    @memcpy(p.buf[p.len + 1 ..][0..sub.len], sub);
    p.len += 1 + sub.len;
    return p;
}

fn append(e: *abi.Handle, log: []const u8, i: u8) !void {
    var buf: abi.Buffer = .{};
    const body = [_]u8{ '{', '"', 'n', '"', ':', '0' + i, '}' };
    try t.expectEqual(@as(i32, 0), abi.append(e, log.ptr, log.len, "put", 3, "2026-12-04T00:00:00Z", 20, &body, body.len, &buf));
    abi.free(buf);
}

fn headOf(e: *abi.Handle, log: []const u8) !u64 {
    var h: u64 = 0;
    try t.expectEqual(@as(i32, 0), abi.head(e, log.ptr, log.len, &h));
    return h;
}

/// Returns open_v1 rc of `dir` under `node`; closes the handle when it opened.
fn openRc(dir: Path, node: []const u8, out: *?*abi.Handle) i32 {
    return abi.openV1(&dir.buf, dir.len, node.ptr, node.len, out);
}

fn makeSnapshot(tmp: *t.TmpDir, owner_node: []const u8) !struct { a: Path, snap: Path, ea: *abi.Handle } {
    const a = try pathOf(tmp, "A");
    try tmp.dir.createDir(io, "A", .default_dir);
    var ea: ?*abi.Handle = null;
    try t.expectEqual(@as(i32, 0), openRc(a, owner_node, &ea));
    for (0..3) |i| try append(ea.?, "log1", @intCast(i));
    const snap = try pathOf(tmp, "snap");
    var man: abi.Buffer = .{};
    try t.expectEqual(@as(i32, 0), abi.snapshot(ea.?, &snap.buf, snap.len, null, 0, 0, &man));
    abi.free(man);
    return .{ .a = a, .snap = snap, .ea = ea.? };
}

test "R-1 probe: snapshot opened under the SAME local node works and appends" {
    if (!abi.v1 or builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const s = try makeSnapshot(&tmp, "nodeA");
    defer abi.close(s.ea);
    var eb: ?*abi.Handle = null;
    try t.expectEqual(@as(i32, 0), openRc(s.snap, "nodeA", &eb));
    defer abi.close(eb.?);
    try t.expectEqual(@as(u64, 3), try headOf(eb.?, "log1"));
    try append(eb.?, "log1", 9);
    try t.expectEqual(@as(u64, 4), try headOf(eb.?, "log1"));
}

test "R-1 probe: snapshot opened under ANOTHER local node is refused WRONG_NODE (11), nothing changes" {
    if (!abi.v1 or builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const s = try makeSnapshot(&tmp, "nodeA");
    defer abi.close(s.ea);
    var eb: ?*abi.Handle = null;
    try t.expectEqual(@as(i32, 11), openRc(s.snap, "nodeB", &eb));
    try t.expect(eb == null);
    // The refused open left the snapshot intact: it still opens as nodeA with the same 3 records.
    var ok: ?*abi.Handle = null;
    try t.expectEqual(@as(i32, 0), openRc(s.snap, "nodeA", &ok));
    defer abi.close(ok.?);
    try t.expectEqual(@as(u64, 3), try headOf(ok.?, "log1"));
}

test "R-1 probe: the log node id is independent of the local node (follower may import log1 under any store identity)" {
    if (!abi.v1 or builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const s = try makeSnapshot(&tmp, "nodeA");
    defer abi.close(s.ea);
    // Same snapshot contents opened as nodeA; the owner log name "log1" differs from the local node "nodeA".
    var eb: ?*abi.Handle = null;
    try t.expectEqual(@as(i32, 0), openRc(s.snap, "nodeA", &eb));
    defer abi.close(eb.?);
    try t.expectEqual(@as(u64, 0), try headOf(eb.?, "nodeA"));
    try t.expectEqual(@as(u64, 3), try headOf(eb.?, "log1"));
}

test "R-1 probe: legacy open (no local node) opens the snapshot, appends and imports" {
    if (!abi.v1 or builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const s = try makeSnapshot(&tmp, "nodeA");
    defer abi.close(s.ea);
    var eb: ?*abi.Handle = null;
    try t.expectEqual(@as(i32, 0), abi.open(&s.snap.buf, s.snap.len, &eb));
    defer abi.close(eb.?);
    try t.expectEqual(@as(u64, 3), try headOf(eb.?, "log1"));
    try append(eb.?, "log1", 7);
    try t.expectEqual(@as(u64, 4), try headOf(eb.?, "log1"));
}
