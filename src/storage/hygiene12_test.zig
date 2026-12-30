//! Storage hygiene, proven with the FaultIo seam:
//!  1. orphan chunk-dir removal syncs the directory after EACH removal and returns a failed sync.
//! Items 2 (restore staging delete/sync failures returned) and 3 (backup staging exclusive, renamed
//! after fsync) need the engine and live in src/u1118_backup_hostile_test.zig as "hygiene12:" tests.
const std = @import("std");
const t = std.testing;
const format = @import("grove_format.zig");
const chunk = @import("grove_chunk.zig");
const faultio = @import("grove_fault_io.zig");

/// Counts visits of `point`; fails the visit number `fail_at` (1-based, 0 = never) with `fail`.
const Count = struct {
    point: format.FaultPoint,
    fail: format.FaultAction = .sync_failure,
    fail_at: usize = 0,
    calls: usize = 0,
    fn visitHook(raw: *anyopaque, point: format.FaultPoint, _: u64) format.FaultAction {
        const self: *Count = @ptrCast(@alignCast(raw));
        if (point != self.point) return .proceed;
        self.calls += 1;
        return if (self.calls == self.fail_at) self.fail else .proceed;
    }
    fn hook(self: *Count) format.FaultHook {
        return .{ .context = self, .visit = visitHook };
    }
};

fn orphanDir(dir: std.Io.Dir, seed: u8) !void {
    var h: chunk.Hash = @splat(seed);
    h[0] = 0x1e;
    h[1] = 0x20;
    try dir.createDirPath(t.io, &chunk.path(h));
}

fn store(dir: std.Io.Dir, fault: faultio.Link) chunk.Store {
    return .{ .allocator = t.allocator, .io = t.io, .dir = dir, .uuid = @splat(7), .fault = fault };
}

test "hygiene12: orphan removal syncs the directory after each removal" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try orphanDir(tmp.dir, 1);
    try orphanDir(tmp.dir, 2);
    var counter: Count = .{ .point = .directory_sync };
    var hook = counter.hook();
    var fault: faultio.State = .{};
    fault.attach(format, &hook);
    try t.expectEqual(@as(usize, 2), try store(tmp.dir, faultio.link(&fault)).removeOrphans());
    try t.expectEqual(@as(usize, 2), counter.calls);
}

test "hygiene12: orphan removal returns a failed directory sync and stops" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try orphanDir(tmp.dir, 1);
    try orphanDir(tmp.dir, 2);
    var counter: Count = .{ .point = .directory_sync, .fail_at = 1 };
    var hook = counter.hook();
    var fault: faultio.State = .{};
    fault.attach(format, &hook);
    try t.expectError(error.InputOutput, store(tmp.dir, faultio.link(&fault)).removeOrphans());
    // Nothing further was removed after the unsynced removal.
    try t.expectEqual(@as(usize, 1), counter.calls);
    var left: usize = 0;
    var it = tmp.dir.iterate();
    while (try it.next(t.io)) |_| left += 1;
    try t.expectEqual(@as(usize, 1), left);
}
