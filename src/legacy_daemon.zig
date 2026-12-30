//! Foreground POSIX process host for the same-user RU-05 writer.
const std = @import("std");
const host = @import("server/legacy_host.zig");
const listener = @import("server/listener.zig");
const runtime = @import("service/runtime.zig");
const frame = @import("storage/store_frame.zig");
const posix = std.posix;
const Io = std.Io;
const fd_t = posix.fd_t;
const nonblock: c_int = @bitCast(posix.O{ .NONBLOCK = true });
// One handshake worker can offer a replacement when all clients are online.
const max_workers = listener.max_clients + 1;

const Arguments = struct { path: []const u8, node: []const u8 };

fn parse(args: []const []const u8) !Arguments {
    const result: Arguments = if (args.len == 4 and std.mem.eql(u8, args[2], "--node"))
        .{ .path = args[1], .node = args[3] }
    else if (args.len == 5 and std.mem.eql(u8, args[1], "--store") and std.mem.eql(u8, args[3], "--node"))
        .{ .path = args[2], .node = args[4] }
    else
        return error.InvalidArguments;
    if (result.path.len == 0 or result.node.len == 0 or std.mem.startsWith(u8, result.path, "--")) return error.InvalidArguments;
    return result;
}

pub fn main(init: std.process.Init) u8 {
    run(init) catch |err| {
        if (err == error.InvalidArguments) {
            std.debug.print("usage: rural-server [--store] DIR --node NAME\n", .{});
        } else std.debug.print("{s}\n", .{@errorName(err)});
        return if (err == error.OutcomeUnknown) 12 else 8;
    };
    return 0;
}

fn run(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const options = try parse(args);
    const wake = try Wake.init();
    defer wake.deinit();
    const signals = Signals.install(wake.write_fd);
    defer signals.restore();
    if (halt.load(.acquire)) return;

    const server = try host.Host.open(init.gpa, init.io, options.path, options.node, init.environ_map.get("XDG_RUNTIME_DIR"));
    defer server.close();
    var workers: [max_workers]Worker = @splat(.{});
    defer {
        // Stop publication and admission before waiting for socket readers.
        server.stop();
        abortIfFatal(server);
        for (&workers) |*worker| if (worker.thread) |thread| thread.join();
        abortIfFatal(server);
    }
    const server_fd = server.address.server.socket.handle;
    try setBlocking(server_fd, false);
    // Host.open completes recovery and publishes the listening address.
    // If shutdown was requested during startup, leave without announcing READY.
    if (halt.load(.acquire)) return;
    if (init.environ_map.get("NOTIFY_SOCKET")) |notify_socket| {
        if (notify_socket.len != 0) runtime.notifyStateNonblocking(notify_socket, "READY=1") catch {};
    }
    while (!halt.load(.acquire)) {
        const free = collectWorkers(&workers);
        var fds = [_]posix.pollfd{
            .{ .fd = wake.read_fd, .events = posix.POLL.IN, .revents = 0 },
            .{ .fd = server_fd, .events = posix.POLL.IN, .revents = 0 },
        };
        _ = try posix.poll(&fds, -1);
        abortIfFatal(server);
        if (halt.load(.acquire)) break;
        if (fds[0].revents != 0) {
            try wake.drain();
            // Re-read both the worker slots and the stop flag before accepting.
            continue;
        }
        if (fds[1].revents & (posix.POLL.ERR | posix.POLL.HUP | posix.POLL.NVAL) != 0)
            return error.ListenerFailed;
        if (fds[1].revents & posix.POLL.IN == 0) continue;
        const stream = (try accept(server)) orelse continue;
        if (halt.load(.acquire)) {
            stream.close(server.io);
            break;
        }
        listener.authenticate(stream) catch {
            refuse(stream, 11, "PeerRefused");
            stream.close(server.io);
            continue;
        };
        if (free) |worker| {
            worker.start(server, stream, wake.write_fd) catch {
                refuse(stream, 7, "TooManyClients");
                stream.close(server.io);
                continue;
            };
        } else {
            refuse(stream, 7, "TooManyClients");
            stream.close(server.io);
        }
    }
}

/// The wake pipe coalesces events. Both writers use nonblocking writes, so a
/// full pipe is already sufficient to wake the polling owner.
const Wake = struct {
    read_fd: fd_t,
    write_fd: fd_t,

    fn init() !Wake {
        var pipe: [2]fd_t = undefined;
        if (std.c.pipe(&pipe) != 0) return error.WakePipeFailed;
        const wake: Wake = .{ .read_fd = pipe[0], .write_fd = pipe[1] };
        errdefer wake.deinit();
        for (pipe) |fd| {
            try closeOnExec(fd);
            try setBlocking(fd, false);
        }
        return wake;
    }

    fn drain(self: Wake) !void {
        var bytes: [256]u8 = undefined;
        const n = std.c.read(self.read_fd, &bytes, bytes.len);
        if (n > 0) return;
        if (n < 0 and (posix.errno(n) == .AGAIN or posix.errno(n) == .INTR)) return;
        return error.WakePipeFailed;
    }

    fn deinit(self: Wake) void {
        _ = std.c.close(self.write_fd);
        _ = std.c.close(self.read_fd);
    }
};

fn wakeOwner(fd: fd_t) void {
    // write(2) is async-signal-safe. Retry only an interrupted write; EAGAIN
    // means the owner already has an unread wakeup.
    while (true) {
        const n = std.c.write(fd, "x", 1);
        if (posix.errno(n) != .INTR) return;
    }
}

var halt = std.atomic.Value(bool).init(false);
var signal_fd = std.atomic.Value(fd_t).init(-1);

fn onSignal(_: posix.SIG) callconv(.c) void {
    const errno = std.c._errno();
    const backup = errno.*;
    defer errno.* = backup;
    halt.store(true, .release);
    const fd = signal_fd.load(.acquire);
    if (fd >= 0) wakeOwner(fd);
}

const Signals = struct {
    original_int: posix.Sigaction,
    original_term: posix.Sigaction,
    original_pipe: posix.Sigaction,

    fn install(fd: fd_t) Signals {
        halt.store(false, .release);
        signal_fd.store(fd, .release);
        const action: posix.Sigaction = .{ .handler = .{ .handler = onSignal }, .mask = posix.sigemptyset(), .flags = 0 };
        const ignore: posix.Sigaction = .{ .handler = .{ .handler = posix.SIG.IGN }, .mask = posix.sigemptyset(), .flags = 0 };
        var old: Signals = undefined;
        posix.sigaction(.INT, &action, &old.original_int);
        posix.sigaction(.TERM, &action, &old.original_term);
        posix.sigaction(.PIPE, &ignore, &old.original_pipe);
        return old;
    }

    fn restore(old: Signals) void {
        signal_fd.store(-1, .release);
        posix.sigaction(.PIPE, &old.original_pipe, null);
        posix.sigaction(.TERM, &old.original_term, null);
        posix.sigaction(.INT, &old.original_int, null);
    }
};

const Worker = struct {
    thread: ?std.Thread = null,
    done: std.atomic.Value(bool) = .init(false),
    fn start(self: *Worker, server: *host.Host, stream: Io.net.Stream, wake_fd: fd_t) !void {
        self.done.store(false, .monotonic);
        self.thread = try std.Thread.spawn(.{ .stack_size = 2 << 20 }, serve, .{ self, server, stream, wake_fd });
    }

    fn serve(self: *Worker, server: *host.Host, stream: Io.net.Stream, wake_fd: fd_t) void {
        server.serve(stream) catch {};
        self.done.store(true, .release);
        wakeOwner(wake_fd);
    }
};

fn collectWorkers(workers: *[max_workers]Worker) ?*Worker {
    var free: ?*Worker = null;
    for (workers) |*worker| {
        if (worker.thread) |thread| {
            if (!worker.done.load(.acquire)) continue;
            thread.join();
            worker.thread = null;
        }
        if (free == null) free = worker;
    }
    return free;
}

fn abortIfFatal(server: *host.Host) void {
    // Do not close the writer after an uncertain decision. Recovery sees the
    // same state it would see after a process crash.
    if (server.fatal()) std.process.exit(12);
}

fn setBlocking(fd: fd_t, blocking: bool) !void {
    const flags = std.c.fcntl(fd, posix.F.GETFL);
    if (flags < 0) return error.SocketFlagsFailed;
    const next = if (blocking) flags & ~nonblock else flags | nonblock;
    if (next != flags and std.c.fcntl(fd, posix.F.SETFL, next) < 0) return error.SocketFlagsFailed;
}

fn closeOnExec(fd: fd_t) !void {
    if (std.c.fcntl(fd, posix.F.SETFD, @as(c_int, posix.FD_CLOEXEC)) < 0) return error.SocketFlagsFailed;
}

fn accept(server: *host.Host) !?Io.net.Stream {
    const socket = server.address.server.socket;
    // Zig's threaded accept expects a blocking FD. Use native nonblocking
    // accept so a readiness notification cannot strand shutdown on a race.
    const fd = std.c.accept(socket.handle, null, null);
    switch (posix.errno(fd)) {
        .SUCCESS => {},
        .AGAIN, .INTR, .CONNABORTED => return null,
        else => return error.ListenerFailed,
    }
    errdefer _ = std.c.close(fd);
    try closeOnExec(fd);
    try setBlocking(fd, true);
    return .{ .socket = .{ .handle = fd, .address = socket.address } };
}

fn refuse(stream: Io.net.Stream, code: u32, text: []const u8) void {
    var buffer: [frame.header_size + 4 + "TooManyClients".len]u8 = undefined;
    const payload = buffer[frame.header_size .. frame.header_size + 4 + text.len];
    std.mem.writeInt(u32, payload[0..4], @intCast(text.len), .little);
    @memcpy(payload[4..], text);
    const size: u32 = @intCast(payload.len);
    const header: frame.Header = .{ .metadata = .{ .kind = .answer, .operation = .hello, .number = 0, .code = code }, .length = size, .total = size };
    buffer[0..frame.header_size].* = header.encode(0) catch unreachable;
    // A client that hasn't read HELLO may not read this refusal either.
    // Best-effort nonblocking send keeps every worker and the owner bounded.
    _ = std.c.send(stream.socket.handle, &buffer, frame.header_size + payload.len, posix.MSG.DONTWAIT);
}

test "legacy daemon accepts requested and documented foreground argument forms" {
    const e = std.testing;
    try e.expectEqualDeep(Arguments{ .path = "/tmp/s", .node = "atlas" }, try parse(&.{ "rural-server", "/tmp/s", "--node", "atlas" }));
    try e.expectEqualDeep(Arguments{ .path = "/tmp/s", .node = "atlas" }, try parse(&.{ "rural-server", "--store", "/tmp/s", "--node", "atlas" }));
    try e.expectError(error.InvalidArguments, parse(&.{ "rural-server", "/tmp/s", "--node" }));
    try e.expectError(error.InvalidArguments, parse(&.{ "rural-server", "--unknown", "--node", "atlas" }));
}
