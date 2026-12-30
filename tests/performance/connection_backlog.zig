//! Native TCP backlog and elapsed deadline qualification.

const std = @import("std");
const connection = @import("rural").client_connection;
const Connection = connection.Connection;
const Session = connection.Session;

fn waitDeadline(io: std.Io, deadline: std.Io.Clock.Timestamp) std.Io.Cancelable!void {
    try deadline.wait(io);
}

fn testConnection(port: u16) Connection {
    return .{ .descriptor = .{ .endpoint_port = port, .store_id = .{1} ** 16, .session_id = .{2} ** 16, .owner_token_file = "owner-token" }, .expected_store = .{1} ** 16, .expected_session = .{2} ** 16, .bearer_token = "owner-secret" };
}

fn saturateLoopbackBacklog(io: std.Io) !void {
    const address: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var listener = try address.listen(io, .{ .kernel_backlog = 1 });
    defer listener.deinit(io);
    var sessions: [8]Session = undefined;
    var opened: usize = 0;
    defer for (sessions[0..opened]) |*session| session.close();
    for (0..sessions.len) |_| {
        const began = std.Io.Clock.Timestamp.now(io, .awake);
        const session = Session.openTimed(std.testing.allocator, io, testConnection(listener.socket.address.ip4.port), 100) catch |err| switch (err) {
            // A full native accept queue can reset a new connection before
            // the deadline. Require a live listener first. The client unit
            // test for a blocked connector still requires DeadlineExceeded.
            error.DeadlineExceeded, error.ConnectionResetByPeer => {
                if (opened == 0) return err;
                const elapsed = began.durationTo(.now(io, .awake)).raw.toMilliseconds();
                if (err == error.DeadlineExceeded) try std.testing.expect(elapsed >= 95);
                try std.testing.expect(elapsed < 2000);
                return;
            },
            else => return err,
        };
        sessions[opened] = session;
        opened += 1;
    }
    // A kernel may enlarge the requested backlog. Do not pretend that an
    // unsaturated fixture exercised blocked native connect.
    return error.SkipZigTest;
}

test "PF08 native loopback backlog connect obeys a bounded deadline when saturated" {
    if (@import("builtin").os.tag != .macos) return error.SkipZigTest;
    var threaded_io: std.Io.Threaded = .init(std.testing.allocator, .{ .concurrent_limit = .limited(12) });
    defer threaded_io.deinit();
    const io = threaded_io.io();
    const Completion = union(enum) { probe: anyerror!void, timeout: std.Io.Cancelable!void };
    var results: [2]Completion = undefined;
    var select: std.Io.Select(Completion) = .init(io, &results);
    defer select.cancelDiscard();
    try select.concurrent(.probe, saturateLoopbackBacklog, .{io});
    try select.concurrent(.timeout, waitDeadline, .{ io, std.Io.Clock.Timestamp.fromNow(io, .{ .raw = .fromSeconds(2), .clock = .awake }) });
    switch (try select.await()) {
        .probe => |result| try result,
        .timeout => return error.TestDeadlineExceeded,
    }
}
