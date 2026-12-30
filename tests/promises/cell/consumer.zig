//! Production-root compile/run fixture: no fixture hook declaration.
const std = @import("std");
const cell = @import("cell");
const c = @cImport({
    @cInclude("sys/stat.h");
});
pub fn main() !void {
    const a = std.heap.page_allocator;
    if (c.mkdir("consumer-store", 0o755) != 0) return error.CreateDirectory;
    var s = try cell.Cell.open(a, "consumer-store", "consumer", .{});
    defer s.close() catch unreachable;
    var r = cell.Request{ .branch = "main", .principal = @splat(1), .epoch = 1, .id = @splat(2), .intent_hash = undefined, .expected = null, .operation = .{ .bootstrap = null } };
    r.intent_hash = try cell.intentHash(a, s.identity(), r, &.{});
    var o = try s.commit(r, &.{});
    defer o.deinit();
    if (o != .committed) return error.ExpectedCommit;
    var snap = try s.snapshot("main");
    defer snap.release() catch unreachable;
    if (try s.readAt(snap, "missing", a) != null) return error.ExpectedAbsent;
    var page = try s.scanAt(snap, "", null, 1, a);
    defer page.deinit();
    if (page.rows.len != 0 or page.more or page.work_entries != 0) return error.ExpectedEmpty;
}
