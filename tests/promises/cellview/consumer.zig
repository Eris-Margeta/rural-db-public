const std = @import("std");
const cell = @import("cell");
const native = @import("native_grove");
const c = @cImport({
    @cInclude("sys/stat.h");
});
pub fn main() !void {
    const a = std.heap.page_allocator;
    if (c.mkdir("native-consumer", 0o755) != 0) return error.CreateDirectory;
    var owner = try cell.Cell.open(a, "native-consumer", "native", .{});
    defer owner.close() catch unreachable;
    var r = cell.Request{ .branch = "main", .principal = @splat(1), .epoch = 1, .id = @splat(1), .expected = null, .operation = .{ .bootstrap = null }, .intent_hash = undefined };
    r.intent_hash = try cell.intentHash(a, owner.identity(), r, &.{});
    var outcome = try owner.commit(r, &.{});
    defer outcome.deinit();
    if (outcome != .committed) return error.ExpectedCommit;
    var snap = try owner.snapshot("main");
    var work: [65536]u8 = undefined;
    var listing: [65536]u8 = undefined;
    var output: [4096]u8 = undefined;
    var view = try native.capture(&owner, snap, &work);
    defer view.release();
    try snap.release();
    if (!std.mem.eql(u8, &view.identity(), &owner.identity()) or view.sequence() != 1 or view.epoch() != 1 or view.floor() != 1) return error.Metadata;
    _ = view.descriptor();
    _ = view.data_root();
    if (try view.read("absent", &work) != null) return error.ExpectedAbsent;
    const page = try view.scan("", null, 1, .{ .work = &work, .listing = &listing, .output = &output }, .{}, .{});
    if (page.rows.len != 0 or page.more or page.work_entries != 0) return error.ExpectedEmpty;
}
