//! Test-only UDP transport for pipe tests. Both sockets bind exclusively to
//! IPv4 loopback on kernel-assigned ports. No external address is accepted.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const net = Io.net;

comptime {
    if (!builtin.is_test) @compileError("pipe datagram fixture is test-only");
}

const max_datagram = 1232;
const receive_timeout: Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } };

fn isLoopback(address: *const net.IpAddress) bool {
    const port = address.getPort();
    return port != 0 and address.eql(&.{ .ip4 = .loopback(port) });
}

const Endpoints = struct {
    source: *const net.Socket,
    destination: *const net.Socket,

    fn check(self: Endpoints) !void {
        if (!isLoopback(&self.source.address) or !isLoopback(&self.destination.address) or
            self.source.address.eql(&self.destination.address) or
            self.source.handle == self.destination.handle) return error.InvalidEndpoints;
    }

    fn receive(self: Endpoints, io: Io, wire: []const u8, out: []u8, timeout: Io.Timeout) ![]const u8 {
        // The socket's exact address and port establish the destination.
        // Receiving on this handle excludes traffic sent to its counterpart.
        var buffer: [max_datagram]u8 = undefined;
        const message = try self.destination.receiveTimeout(io, &buffer, timeout);
        if (message.flags.trunc) return error.DatagramTruncated;
        if (!message.from.eql(&self.source.address)) return error.UnexpectedSource;
        if (message.data.len != wire.len) return error.DatagramLengthMismatch;
        if (!std.mem.eql(u8, wire, message.data)) return error.DatagramPayloadMismatch;
        @memcpy(out[0..wire.len], message.data);
        return out[0..wire.len];
    }
};

pub const Pair = struct {
    io: Io,
    initiator: net.Socket,
    responder: net.Socket,

    pub fn init(io: Io) !Pair {
        const address: net.IpAddress = .{ .ip4 = .loopback(0) };
        const options: net.IpAddress.BindOptions = .{ .mode = .dgram, .protocol = .udp };
        const initiator = try address.bind(io, options);
        errdefer initiator.close(io);
        const responder = try address.bind(io, options);
        errdefer responder.close(io);
        const pair: Pair = .{ .io = io, .initiator = initiator, .responder = responder };
        try pair.endpoints(true).check();
        return pair;
    }

    pub fn deinit(self: *Pair) void {
        self.responder.close(self.io);
        self.initiator.close(self.io);
        self.* = undefined;
    }

    fn endpoints(self: *const Pair, from_initiator: bool) Endpoints {
        return if (from_initiator)
            .{ .source = &self.initiator, .destination = &self.responder }
        else
            .{ .source = &self.responder, .destination = &self.initiator };
    }

    /// Send and receive one exact datagram. The returned bytes borrow `out`.
    pub fn transfer(self: *Pair, from_initiator: bool, wire: []const u8, out: []u8) ![]const u8 {
        if (wire.len == 0 or wire.len > max_datagram) return error.InvalidDatagramLength;
        if (out.len < wire.len) return error.OutputTooSmall;
        const ends = self.endpoints(from_initiator);
        try ends.check();
        try ends.source.send(self.io, &ends.destination.address, wire);
        return ends.receive(self.io, wire, out, receive_timeout);
    }
};

const e = std.testing;

test "peer pipe datagram transfers one byte and a full payload in opposite directions" {
    var pair = try Pair.init(e.io);
    defer pair.deinit();
    try e.expect(isLoopback(&pair.initiator.address));
    try e.expect(isLoopback(&pair.responder.address));
    try e.expect(pair.initiator.address.getPort() != pair.responder.address.getPort());

    var out: [max_datagram]u8 = undefined;
    const one = [_]u8{0};
    try e.expectEqualSlices(u8, &one, try pair.transfer(true, &one, &out));
    var wire: [max_datagram]u8 = undefined;
    for (&wire, 0..) |*byte, i| byte.* = @truncate(i);
    try e.expectEqualSlices(u8, &wire, try pair.transfer(false, &wire, &out));
}

test "peer pipe datagram rejects invalid sends and short output before sending" {
    var pair = try Pair.init(e.io);
    defer pair.deinit();
    var out: [max_datagram]u8 = undefined;
    const oversized: [max_datagram + 1]u8 = @splat(1);
    try e.expectError(error.InvalidDatagramLength, pair.transfer(true, &.{}, &out));
    try e.expectError(error.InvalidDatagramLength, pair.transfer(false, &oversized, &out));
    try e.expectError(error.OutputTooSmall, pair.transfer(true, "too long", out[0..1]));
    try e.expectEqualSlices(u8, "ok", try pair.transfer(true, "ok", &out));
}

test "peer pipe datagram rejects wrong source, length, payload and truncation" {
    var pair = try Pair.init(e.io);
    defer pair.deinit();
    const ends = pair.endpoints(true);
    var out: [max_datagram]u8 = @splat(0);
    try ends.destination.send(e.io, &ends.destination.address, "ok");
    try e.expectError(error.UnexpectedSource, ends.receive(e.io, "ok", &out, receive_timeout));
    try ends.source.send(e.io, &ends.destination.address, "x");
    try e.expectError(error.DatagramLengthMismatch, ends.receive(e.io, "ok", &out, receive_timeout));
    try ends.source.send(e.io, &ends.destination.address, "no");
    try e.expectError(error.DatagramPayloadMismatch, ends.receive(e.io, "ok", &out, receive_timeout));
    const oversized: [max_datagram + 1]u8 = @splat(1);
    try ends.source.send(e.io, &ends.destination.address, &oversized);
    try e.expectError(error.DatagramTruncated, ends.receive(e.io, oversized[0..max_datagram], &out, receive_timeout));
    try e.expect(std.mem.allEqual(u8, &out, 0));
}

test "peer pipe datagram times out if the packet goes to the wrong destination" {
    var pair = try Pair.init(e.io);
    defer pair.deinit();
    const ends = pair.endpoints(true);
    try ends.source.send(e.io, &ends.source.address, "ok");
    var out: [2]u8 = undefined;
    const timeout: Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(20), .clock = .awake } };
    try e.expectError(error.Timeout, ends.receive(e.io, "ok", &out, timeout));
}
