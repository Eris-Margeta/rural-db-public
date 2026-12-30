//! Local TCP byte transport for pipe tests.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Stream = Io.net.Stream;

comptime {
    if (!builtin.is_test) @compileError("pipe loopback fixture is test-only");
}

const max_wire_len = 16388;

pub const Pair = struct {
    io: Io,
    streams: ?[2]Stream,

    pub fn init(io: Io) !Pair {
        const address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
        var listener = try address.listen(io, .{ .kernel_backlog = 1 });
        defer listener.deinit(io);

        const bound: Io.net.IpAddress = .{ .ip4 = .loopback(listener.socket.address.ip4.port) };
        const initiator = try bound.connect(io, .{ .mode = .stream });
        errdefer initiator.close(io);
        const responder = try listener.accept(io);
        return .{ .io = io, .streams = .{ initiator, responder } };
    }

    pub fn deinit(self: *Pair) void {
        if (self.streams) |streams| {
            for (streams) |stream| stream.close(self.io);
            self.streams = null;
        }
    }

    pub fn transfer(self: *Pair, from_initiator: bool, wire: []const u8, out: []u8) ![]const u8 {
        if (wire.len == 0 or wire.len > max_wire_len) return error.InvalidLength;
        if (out.len < wire.len) return error.OutputTooSmall;
        const streams = self.streams orelse return error.Closed;
        const sender, const receiver = if (from_initiator) .{ streams[0], streams[1] } else .{ streams[1], streams[0] };
        const received = out[0..wire.len];

        // The socket tasks may run together, even when the caller uses one buffer.
        var snapshot: [max_wire_len]u8 = undefined;
        @memcpy(snapshot[0..wire.len], wire);
        errdefer self.deinit();
        const Completion = union(enum) {
            written: anyerror!void,
            read: anyerror!void,
            timeout: Io.Cancelable!void,
        };
        var results: [3]Completion = undefined;
        var select: Io.Select(Completion) = .init(self.io, &results);
        defer select.cancelDiscard();

        const deadline: Io.Clock.Timestamp = .fromNow(self.io, .{ .raw = .fromSeconds(5), .clock = .awake });
        try select.concurrent(.timeout, Io.Clock.Timestamp.wait, .{ deadline, self.io });
        try select.concurrent(.written, writeAll, .{ self.io, sender, snapshot[0..wire.len] });
        try select.concurrent(.read, readAll, .{ self.io, receiver, received });
        for (0..2) |_| {
            switch (try select.await()) {
                .written, .read => |result| try result,
                .timeout => |result| {
                    try result;
                    return error.TransferTimeout;
                },
            }
        }
        return received;
    }
};

fn writeAll(io: Io, stream: Stream, data: []const u8) !void {
    var writer = stream.writer(io, &.{});
    writer.interface.writeAll(data) catch return writer.err orelse error.WriteFailed;
}

fn readAll(io: Io, stream: Stream, data: []u8) !void {
    var reader = stream.reader(io, &.{});
    reader.interface.readSliceAll(data) catch |err| return reader.err orelse err;
}

test "peer pipe loopback transfers exact bytes in both directions" {
    var pair = try Pair.init(std.testing.io);
    defer pair.deinit();

    var wire: [max_wire_len]u8 = undefined;
    for (&wire, 0..) |*byte, i| byte.* = @truncate(i);
    var out: [max_wire_len + 1]u8 = undefined;
    out[max_wire_len] = 0xff;
    try std.testing.expectEqualSlices(u8, &wire, try pair.transfer(true, &wire, &out));
    try std.testing.expectEqual(0xff, out[max_wire_len]);
    try std.testing.expectEqualSlices(u8, &.{0x42}, try pair.transfer(false, &.{0x42}, &out));
    try std.testing.expectEqualSlices(u8, wire[10..74], try pair.transfer(true, out[10..74], out[10..74]));
}

test "peer pipe loopback rejects invalid lengths before sending" {
    var pair = try Pair.init(std.testing.io);
    defer pair.deinit();

    const oversized: [max_wire_len + 1]u8 = @splat(0);
    var out: [1]u8 = undefined;
    try std.testing.expectError(error.InvalidLength, pair.transfer(true, &.{}, &out));
    try std.testing.expectError(error.InvalidLength, pair.transfer(true, &oversized, &out));
    try std.testing.expectError(error.OutputTooSmall, pair.transfer(true, &.{ 0xab, 0xcd }, &out));
    try std.testing.expectEqualSlices(u8, &.{0xef}, try pair.transfer(true, &.{0xef}, &out));
}
