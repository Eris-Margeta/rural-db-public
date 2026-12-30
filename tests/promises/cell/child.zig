const std = @import("std");
const cell = @import("cell");
const c = @cImport({
    @cInclude("sys/stat.h");
    @cInclude("signal.h");
    @cInclude("unistd.h");
});
pub const cell_fixture = true;
fn die(stage: cell.Stage) bool {
    if (stage == .after_publish) {
        _ = c.kill(c.getpid(), c.SIGKILL);
        unreachable;
    }
    return false;
}
fn req(s: *cell.Cell, expected: ?cell.Hash, op: cell.Operation, id: u8, ms: []const cell.Mutation) !cell.Request {
    var r = cell.Request{ .branch = "main", .principal = @splat(1), .epoch = 1, .id = @splat(id), .expected = expected, .operation = op, .intent_hash = undefined };
    r.intent_hash = try cell.intentHash(std.heap.page_allocator, s.identity(), r, ms);
    return r;
}
pub fn main(init: std.process.Init) !void {
    const a = std.heap.page_allocator;
    const args = try init.minimal.args.toSlice(a);
    defer a.free(args);
    const publishing = std.mem.eql(u8, args[1], "publish");
    if (publishing) std.debug.assert(c.mkdir("child-store", 0o755) == 0);
    var s = try cell.Cell.open(a, "child-store", "cell-fixture", .{});
    defer s.close() catch unreachable;
    const b = try req(&s, null, .{ .bootstrap = null }, 0, &.{});
    var bootstrap = try s.commit(b, &.{});
    defer bootstrap.deinit();
    const ms = [_]cell.Mutation{ .{ .key = "left", .value = "L" }, .{ .key = "right", .value = "R" } };
    if (publishing) {
        var snap = try s.snapshot("main");
        defer snap.release() catch unreachable;
        const r = try req(&s, snap.descriptor, .write, 1, &ms);
        // External client keeps its exact request and expected complete result.
        const io = init.io;
        var f = try std.Io.Dir.cwd().createFile(io, "request", .{});
        defer f.close(io);
        try f.writeStreamingAll(io, &snap.descriptor);
        s.setFixtureHook(die);
        var o = try s.commit(r, &ms);
        defer o.deinit();
        return error.ChildWasNotKilled;
    } else {
        var f = try std.Io.Dir.cwd().openFile(init.io, "request", .{});
        defer f.close(init.io);
        var h: cell.Hash = undefined;
        var reader = f.reader(init.io, &.{});
        try reader.interface.readSliceAll(&h);
        const r = try req(&s, h, .write, 1, &ms);
        var o = try s.commit(r, &ms);
        defer o.deinit();
        if (o != .replay) return error.ExpectedReplay;
        var snap = try s.snapshot("main");
        defer snap.release() catch unreachable;
        if (snap.sequence != 2) return error.RepeatedEffect;
        for (ms) |m| {
            var v = (try s.readAt(snap, m.key, a)).?;
            defer v.deinit();
            if (!std.mem.eql(u8, v.bytes, m.value.?) or v.revision != 2) return error.PartialPublication;
        }
        // Independently form the complete receipt bytes for this request/result.
        const intent = try cell.canonicalIntent(a, s.identity(), r, &ms);
        defer a.free(intent);
        var expected: std.ArrayList(u8) = .empty;
        defer expected.deinit(a);
        try expected.appendSlice(a, "CELLREC1");
        var n: [8]u8 = undefined;
        std.mem.writeInt(u64, &n, intent.len, .little);
        try expected.appendSlice(a, &n);
        try expected.appendSlice(a, intent);
        try expected.appendSlice(a, &snap.data_root);
        for ([_]u64{ 2, 1, 1 }) |v| {
            std.mem.writeInt(u64, &n, v, .little);
            try expected.appendSlice(a, &n);
        }
        if (!std.mem.eql(u8, expected.items, o.replay.bytes)) return error.InexactReceipt;
    }
}
