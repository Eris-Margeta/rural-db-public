//! Socket egress for the serialized RU-05 host. Pending replies may write
//! immediately after Stop, but they never wait for a stalled peer thereafter.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const posix = std.posix;
const fd_t = posix.fd_t;
const send_flags = posix.MSG.DONTWAIT | if (builtin.os.tag == .linux) posix.MSG.NOSIGNAL else 0;
const nonblock: c_int = @bitCast(posix.O{ .NONBLOCK = true });

/// Shared by all connection writers. Closing the pipe's only write end
/// permanently wakes every poller, including future pollers. The host keeps
/// the read end alive until every writer returns.
pub const Stop = struct {
    read_fd: fd_t,
    write_fd: std.atomic.Value(fd_t),
    failed: std.atomic.Value(bool) = .init(false),

    pub fn init() !Stop {
        var fds: [2]fd_t = undefined;
        if (std.c.pipe(&fds) != 0) return error.EgressStopUnavailable;
        errdefer for (fds) |fd| {
            _ = std.c.close(fd);
        };
        for (fds) |fd| {
            if (std.c.fcntl(fd, posix.F.SETFD, @as(c_int, posix.FD_CLOEXEC)) < 0)
                return error.EgressStopUnavailable;
        }
        return .{ .read_fd = fds[0], .write_fd = .init(fds[1]) };
    }

    pub fn signal(self: *Stop) void {
        const fd = self.write_fd.swap(-1, .acq_rel);
        if (fd >= 0) _ = std.c.close(fd);
    }

    /// Unlike graceful shutdown, storage uncertainty also suppresses
    /// immediate writes by concurrent readers.
    pub fn abort(self: *Stop) void {
        self.failed.store(true, .release);
        self.signal();
    }

    pub fn deinit(self: *Stop) void {
        self.signal();
        _ = std.c.close(self.read_fd);
    }
};

pub const Egress = struct {
    fd: fd_t,
    stop: *Stop,
    interface: Io.Writer,

    /// The caller retains the socket and Stop and serializes reading and
    /// writing on this connection. Keep Egress at a stable address during use.
    /// Authenticate the socket first so macOS applies SO_NOSIGPIPE.
    pub fn init(stream: Io.net.Stream, stop: *Stop, buffer: []u8) Egress {
        return .{
            .fd = stream.socket.handle,
            .stop = stop,
            .interface = .{ .vtable = &.{ .drain = drain }, .buffer = buffer },
        };
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const self: *Egress = @fieldParentPtr("interface", w);
        if (w.end != 0) return w.consume(try self.send(w.buffered()));
        for (data[0 .. data.len - 1]) |bytes| {
            if (bytes.len != 0) return self.send(bytes);
        }
        const pattern = data[data.len - 1];
        if (splat != 0 and pattern.len != 0) return self.send(pattern);
        return 0;
    }

    fn send(self: *const Egress, bytes: []const u8) Io.Writer.Error!usize {
        // Darwin's AF_UNIX send can block with MSG_DONTWAIT on a blocking
        // descriptor. Temporarily change its mode without changing the
        // blocking read behavior between writes.
        const original = if (builtin.os.tag == .macos) try makeNonblocking(self.fd) else null;
        const result = self.sendNonblocking(bytes);
        if (original) |flags| try setFlags(self.fd, flags);
        return result;
    }

    fn sendNonblocking(self: *const Egress, bytes: []const u8) Io.Writer.Error!usize {
        while (true) {
            if (self.stop.failed.load(.acquire)) return error.WriteFailed;
            const n = std.c.send(self.fd, bytes.ptr, bytes.len, send_flags);
            if (n > 0) return @intCast(n);
            if (n == 0) return error.WriteFailed;
            switch (posix.errno(n)) {
                .INTR => continue,
                .AGAIN => try self.waitWritable(),
                else => return error.WriteFailed,
            }
        }
    }

    fn waitWritable(self: *const Egress) Io.Writer.Error!void {
        var fds = [_]posix.pollfd{
            .{ .fd = self.stop.read_fd, .events = posix.POLL.IN, .revents = 0 },
            .{ .fd = self.fd, .events = posix.POLL.OUT, .revents = 0 },
        };
        _ = posix.poll(&fds, -1) catch return error.WriteFailed;
        if (fds[0].revents != 0 or fds[1].revents & (posix.POLL.ERR | posix.POLL.HUP | posix.POLL.NVAL) != 0)
            return error.WriteFailed;
    }
};

fn makeNonblocking(fd: fd_t) Io.Writer.Error!?c_int {
    const flags = while (true) {
        const rc = std.c.fcntl(fd, posix.F.GETFL);
        switch (posix.errno(rc)) {
            .SUCCESS => break rc,
            .INTR => continue,
            else => return error.WriteFailed,
        }
    };
    if (flags & nonblock != 0) return null;
    try setFlags(fd, flags | nonblock);
    return flags;
}

fn setFlags(fd: fd_t, flags: c_int) Io.Writer.Error!void {
    while (true) {
        const rc = std.c.fcntl(fd, posix.F.SETFL, flags);
        switch (posix.errno(rc)) {
            .SUCCESS => return,
            .INTR => continue,
            else => return error.WriteFailed,
        }
    }
}

const testing = std.testing;
const io = testing.io;

fn socketPair() ![2]Io.net.Stream {
    var fds: [2]fd_t = undefined;
    if (std.c.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &fds) != 0) return error.TestSocketPair;
    errdefer for (fds) |fd| {
        _ = std.c.close(fd);
    };
    if (builtin.os.tag == .macos) for (fds) |fd| {
        const one: c_int = 1;
        if (std.c.setsockopt(fd, std.c.SOL.SOCKET, std.c.SO.NOSIGPIPE, &one, @sizeOf(c_int)) != 0)
            return error.TestSocketPair;
    };
    return .{
        .{ .socket = .{ .handle = fds[0], .address = undefined } },
        .{ .socket = .{ .handle = fds[1], .address = undefined } },
    };
}

fn fill(fd: fd_t) !usize {
    const original = try makeNonblocking(fd);
    defer if (original) |flags| setFlags(fd, flags) catch unreachable;
    const bytes = "x" ** 4096;
    var total: usize = 0;
    while (total < 16 << 20) {
        const n = std.c.send(fd, bytes, bytes.len, send_flags);
        if (n > 0) {
            total += @intCast(n);
        } else switch (posix.errno(n)) {
            .AGAIN => return total,
            .INTR => continue,
            else => return error.TestSocketFill,
        }
    }
    return error.TestSocketDidNotBlock;
}

const Worker = struct {
    socket: Io.net.Stream,
    stop: *Stop,
    started: Io.Event = .unset,
    finished: Io.Event = .unset,
    result: Io.Writer.Error!void = error.WriteFailed,

    fn run(self: *Worker) void {
        defer self.finished.set(io);
        var writer = Egress.init(self.socket, self.stop, &.{});
        self.started.set(io);
        self.result = writer.interface.writeAll("y");
    }
};

const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } };

test "transaction legacy egress keeps buffer and splat ordering, including writable shutdown" {
    const sockets = try socketPair();
    defer for (sockets) |stream| stream.close(io);
    var stop = try Stop.init();
    defer stop.deinit();
    var buffer: [4]u8 = undefined;
    var writer = Egress.init(sockets[0], &stop, &buffer);
    try writer.interface.writeAll("ab");
    var vec = [_][]const u8{ "c", "de" };
    try writer.interface.writeSplatAll(&vec, 3);
    stop.signal();
    stop.signal();
    try writer.interface.writeAll("!");
    try writer.interface.flush();
    try testing.expectEqual(0, std.c.fcntl(sockets[0].socket.handle, posix.F.GETFL) & nonblock);
    var reader = sockets[1].reader(io, &.{});
    var out: [10]u8 = undefined;
    try reader.interface.readSliceAll(&out);
    try testing.expectEqualStrings("abcdedede!", &out);
}

test "transaction legacy egress cancellation releases every stalled writer" {
    const sockets = try socketPair();
    defer for (sockets) |stream| stream.close(io);
    var stop = try Stop.init();
    defer stop.deinit();
    try testing.expect(try fill(sockets[0].socket.handle) != 0);
    try testing.expect(try fill(sockets[1].socket.handle) != 0);
    var workers = [_]Worker{ .{ .socket = sockets[0], .stop = &stop }, .{ .socket = sockets[1], .stop = &stop } };
    var threads: [2]std.Thread = undefined;
    var spawned: usize = 0;
    defer {
        stop.signal();
        for (sockets) |stream| stream.shutdown(io, .both) catch {};
        for (threads[0..spawned]) |thread| thread.join();
    }
    for (&workers, &threads) |*worker, *thread| {
        thread.* = try std.Thread.spawn(.{}, Worker.run, .{worker});
        spawned += 1;
        try worker.started.waitTimeout(io, timeout);
    }
    stop.signal();
    for (&workers) |*worker| {
        try worker.finished.waitTimeout(io, timeout);
        try testing.expectError(error.WriteFailed, worker.result);
        try testing.expectEqual(0, std.c.fcntl(worker.socket.socket.handle, posix.F.GETFL) & nonblock);
    }
}

test "transaction legacy egress resumes after a receiver makes room" {
    const sockets = try socketPair();
    defer for (sockets) |stream| stream.close(io);
    var stop = try Stop.init();
    defer stop.deinit();
    var remaining = try fill(sockets[0].socket.handle);
    try testing.expect(remaining != 0);
    var worker: Worker = .{ .socket = sockets[0], .stop = &stop };
    const thread = try std.Thread.spawn(.{}, Worker.run, .{&worker});
    defer {
        stop.signal();
        sockets[0].shutdown(io, .both) catch {};
        thread.join();
    }
    try worker.started.waitTimeout(io, timeout);
    var reader = sockets[1].reader(io, &.{});
    var bytes: [4096]u8 = undefined;
    while (remaining != 0) {
        const size = @min(remaining, bytes.len);
        try reader.interface.readSliceAll(bytes[0..size]);
        try testing.expect(std.mem.allEqual(u8, bytes[0..size], 'x'));
        remaining -= size;
    }
    try worker.finished.waitTimeout(io, timeout);
    try worker.result;
    var last: [1]u8 = undefined;
    try reader.interface.readSliceAll(&last);
    try testing.expectEqual('y', last[0]);
}

test "transaction legacy egress fatal storage failure suppresses a ready buffered answer" {
    const sockets = try socketPair();
    defer for (sockets) |stream| stream.close(io);
    var stop = try Stop.init();
    defer stop.deinit();
    var buffer: [32]u8 = undefined;
    var writer = Egress.init(sockets[0], &stop, &buffer);
    try writer.interface.writeAll("unconfirmed");
    stop.abort();
    try testing.expectError(error.WriteFailed, writer.interface.flush());
    var fds = [_]posix.pollfd{.{ .fd = sockets[1].socket.handle, .events = posix.POLL.IN, .revents = 0 }};
    try testing.expectEqual(0, try posix.poll(&fds, 0));
}
