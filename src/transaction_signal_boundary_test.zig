//! ABI notification and acknowledgment at a held Format-2 storage barrier.
const std = @import("std");
const builtin = @import("builtin");
const abi = @import("grove_abi.zig");
const log = @import("storage/receipt_log.zig");
const fault = @import("storage/grove_fault_io.zig");

const testing = std.testing;
const io = testing.io;
const Io = std.Io;
const c = abi.test_api;
const next: u64 = 2;
const node = "local";
const at = "2026-12-29T00:00:00Z";
const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } };

extern fn rural_notify_fd(reader: *c.Handle, fd: *i32) c_int;

const Barrier = struct {
    inject_early: bool,
    entered: Io.Event = .unset,
    release: Io.Event = .unset,
    follower_progress: Io.Event = .unset,

    fn sync(ctx: *const anyopaque, point: fault.Point, ordinal: u64) fault.Action {
        const self: *Barrier = @ptrCast(@alignCast(@constCast(ctx)));
        // The anchor created this segment. Hold its next frame's first sync,
        // after writing the frame and before publishing the next COMMIT slot.
        if (point == .file_sync and ordinal == 1) {
            self.entered.set(io);
            self.release.waitUncancelable(io);
        }
        return .proceed;
    }

    fn wait(ctx: *anyopaque, point: log.WaitTestPoint, stream: []const u8, seq: u64) bool {
        const self: *Barrier = @ptrCast(@alignCast(ctx));
        if (point != .before_park or seq != next or !std.mem.eql(u8, stream, node)) return false;
        // With the planted defect, let the actual ABI return an OK. The
        // follower itself will signal progress only after collecting that OK.
        if (self.inject_early) return true;
        self.follower_progress.set(io);
        return false;
    }
};

const Waiter = struct {
    fd: i32,
    status: i32 = -1,
    notified_at_return: ?bool = null,
    done: Io.Event = .unset,

    fn run(self: *Waiter, writer: *c.Handle, progress: *Io.Event) void {
        self.status = abi.legacy_server.logWait(writer, node, node.len, next);
        self.notified_at_return = ready(self.fd, 0) catch null;
        self.done.set(io);
        progress.set(io);
    }
};

fn ready(fd: i32, wait_ms: c_int) !bool {
    var poll = [1]std.c.pollfd{.{ .fd = fd, .events = std.c.POLL.IN, .revents = 0 }};
    const rc = std.c.poll(&poll, 1, wait_ms);
    if (rc == 0) return false;
    if (rc != 1 or poll[0].revents != std.c.POLL.IN) return error.NotificationPollFailed;
    return true;
}

fn visible(reader: *c.Handle, anchor: []const u8, expected_next: []const u8) !u64 {
    var generation: u64 = undefined;
    try testing.expectEqual(0, c.refresh(reader, &generation));
    var mark: u64 = undefined;
    try testing.expectEqual(0, abi.legacy_server.logDurable(reader, node, node.len, &mark));
    var first: c.Buffer = .{};
    defer c.free(first);
    try testing.expectEqual(0, c.read(reader, node, node.len, 1, 1, &first));
    try testing.expectEqualSlices(u8, anchor, bytes(first));
    var seen: c.Buffer = .{};
    defer c.free(seen);
    try testing.expectEqual(0, c.read(reader, node, node.len, next, 1, &seen));
    try testing.expectEqualSlices(u8, expected_next, bytes(seen));
    return mark;
}

fn bytes(buffer: c.Buffer) []const u8 {
    return if (buffer.ptr) |ptr| ptr[0..buffer.len] else "";
}

fn checkAcknowledgment(waiter: *const Waiter, visible_mark: u64) !void {
    if (waiter.done.isSet() and waiter.status == 0 and visible_mark < next) return error.AcknowledgedBeforeDurableMark;
}

fn exercise(inject_early: bool) !void {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const directory = path[0..try tmp.dir.realPath(io, &path)];
    var writer_out: ?*c.Handle = null;
    try testing.expectEqual(0, c.openV1(directory.ptr, directory.len, node, node.len, &writer_out));
    const writer = writer_out.?;
    defer c.close(writer);

    var anchor: c.Buffer = .{};
    defer c.free(anchor);
    const first = "{\"row\":1}";
    try testing.expectEqual(0, c.append(writer, node, node.len, "note", 4, at, at.len, first, first.len, &anchor));
    var reader_out: ?*c.Handle = null;
    try testing.expectEqual(0, c.openRead(directory.ptr, directory.len, &reader_out));
    const reader = reader_out.?;
    defer c.close(reader);
    var fd: i32 = -1;
    try testing.expectEqual(0, rural_notify_fd(reader, &fd));
    try testing.expect(fd >= 0);
    defer _ = std.c.close(fd);
    var notice: u64 = undefined;
    try testing.expectEqual(0, c.notifyDrain(reader, &notice));

    var receipt: c.Buffer = .{};
    defer c.free(receipt);
    var assigned: u64 = undefined;
    const second = "{\"row\":2}";
    try testing.expectEqual(0, c.appendSoft(writer, node, node.len, "note", 4, at, at.len, second, second.len, &receipt, &assigned));
    try testing.expectEqual(next, assigned);
    try testing.expect(bytes(receipt).len != 0);

    var barrier: Barrier = .{ .inject_early = inject_early };
    writer.durable.?.fault = .{ .context = &barrier, .callback = Barrier.sync };
    writer.durable.?.wait_test = .{ .context = &barrier, .ack = Barrier.wait };
    defer {
        writer.durable.?.wait_test = null;
        writer.durable.?.fault = .{};
    }
    var leader: Waiter = .{ .fd = fd };
    const first_thread = try std.Thread.spawn(.{}, Waiter.run, .{ &leader, writer, &barrier.entered });
    var follower: Waiter = .{ .fd = fd };
    var second_thread: ?std.Thread = null;
    defer {
        barrier.release.set(io);
        first_thread.join();
        if (second_thread) |thread| thread.join();
    }
    try barrier.entered.waitTimeout(io, timeout);
    try checkAcknowledgment(&leader, try visible(reader, bytes(anchor), ""));

    // Generate a genuine advisory wake without changing the generation or
    // the committed-prefix evidence. Readiness alone grants no permission.
    const notification = try tmp.dir.openFile(io, "NOTIFY", .{ .mode = .read_write, .follow_symlinks = false });
    defer notification.close(io);
    var word: [8]u8 = undefined;
    try testing.expectEqual(word.len, try notification.readPositionalAll(io, &word, 0));
    try notification.writePositionalAll(io, &word, 0);
    try testing.expect(try ready(fd, 10000));

    second_thread = try std.Thread.spawn(.{}, Waiter.run, .{ &follower, writer, &barrier.follower_progress });
    try barrier.follower_progress.waitTimeout(io, timeout);
    try testing.expectEqual(0, c.notifyDrain(reader, &notice));
    const before = try visible(reader, bytes(anchor), "");
    try testing.expectEqual(1, before);
    try checkAcknowledgment(&leader, before);
    try checkAcknowledgment(&follower, before);

    barrier.release.set(io);
    try leader.done.waitTimeout(io, timeout);
    try follower.done.waitTimeout(io, timeout);
    try testing.expectEqual(0, leader.status);
    try testing.expectEqual(0, follower.status);
    try testing.expectEqual(@as(?bool, true), leader.notified_at_return);
    try testing.expectEqual(@as(?bool, true), follower.notified_at_return);
    try testing.expectEqual(0, c.notifyDrain(reader, &notice));
    try testing.expectEqual(next, try visible(reader, bytes(anchor), bytes(receipt)));
}

test "transaction signal boundary acknowledges only the independently visible durable prefix" {
    if (comptime !c.v1 or (builtin.os.tag != .macos and builtin.os.tag != .linux)) return error.SkipZigTest;
    try exercise(false);
    try testing.expectError(error.AcknowledgedBeforeDurableMark, exercise(true));
}
