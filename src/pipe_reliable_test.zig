const std = @import("std");
const frame = @import("transport/pipe_frame.zig");
const reliable = @import("transport/pipe_reliable.zig");
const e = std.testing;
const suites = [_]frame.Suite{ .chacha, .aes };
const wire_capacity = 1232;

const Endpoint = struct {
    state: reliable.State = .{},
    sender: frame.Sender,
    receiver: frame.Receiver,

    fn init(suite: frame.Suite, side: usize) !Endpoint {
        const directions = [_]frame.Direction{ .initiator_to_responder, .responder_to_initiator };
        const keys = [2][32]u8{ @splat(0x35), @splat(0x76) };
        var sender = try frame.Sender.init(.udp, suite, directions[side], @intCast(2 - side), keys[side]);
        errdefer sender.deinit();
        return .{
            .sender = sender,
            .receiver = try frame.Receiver.init(.udp, suite, directions[1 - side], @intCast(side + 1), keys[1 - side]),
        };
    }

    fn deinit(self: *Endpoint) void {
        self.sender.deinit();
        self.receiver.deinit();
    }

    fn emit(self: *Endpoint, now: u64, out: []u8) !?[]const u8 {
        return self.state.emit(&self.sender, now, out);
    }

    fn accept(self: *Endpoint, wire: []const u8) !void {
        var payload: [reliable.header_len + reliable.max_fragment]u8 = undefined;
        try self.state.accept(try self.receiver.open(wire, &payload));
    }
};

const Pair = struct {
    ends: [2]Endpoint,

    fn init(suite: frame.Suite) !Pair {
        var initiator = try Endpoint.init(suite, 0);
        errdefer initiator.deinit();
        return .{ .ends = .{ initiator, try Endpoint.init(suite, 1) } };
    }

    fn deinit(self: *Pair) void {
        for (&self.ends) |*endpoint| endpoint.deinit();
    }
};

fn emitRequired(endpoint: *Endpoint, now: u64, out: []u8) ![]const u8 {
    return (try endpoint.emit(now, out)) orelse error.ExpectedDatagram;
}

fn take(state: *reliable.State, expected: []const u8) !void {
    try e.expectEqualSlices(u8, expected, state.peek() orelse return error.ExpectedDelivery);
    state.consume();
}

fn expectIdle(endpoint: *Endpoint, now: u64) !void {
    const counter = endpoint.sender.next_counter;
    var wire: [wire_capacity]u8 = undefined;
    try e.expectEqual(@as(?u64, null), endpoint.state.nextWake());
    try e.expectEqual(@as(?[]const u8, null), try endpoint.emit(now, &wire));
    try e.expectEqual(@as(?[]const u8, null), try endpoint.emit(now + 1, &wire));
    try e.expectEqual(counter, endpoint.sender.next_counter);
}

const Packet = struct {
    bytes: [wire_capacity]u8 = undefined,
    len: usize,
    from: usize,
    due: u64,
};

const Network = struct {
    packets: [reliable.width * 8]Packet = undefined,
    pending: usize = 0,
    emitted: [2]usize = @splat(0),
    dropped: [2]usize = @splat(0),
    replayed: [2]usize = @splat(0),
    reordered: [2]usize = @splat(0),
    highest: [2]u64 = @splat(0),

    fn append(self: *Network, from: usize, due: u64, wire: []const u8) !void {
        if (self.pending == self.packets.len) return error.SimulationQueueFull;
        var packet: Packet = .{ .len = wire.len, .from = from, .due = due };
        @memcpy(packet.bytes[0..wire.len], wire);
        self.packets[self.pending] = packet;
        self.pending += 1;
    }

    fn send(self: *Network, from: usize, now: u64, wire: []const u8) !void {
        const sequence = self.emitted[from];
        self.emitted[from] += 1;
        const faults = now < 4_000;
        if (faults and sequence % 11 == 3) {
            self.dropped[from] += 1;
            return;
        }
        const delays = [_]u64{ 75, 0, 50, 25 };
        const delay = if (faults) delays[(sequence + from) % delays.len] else 0;
        try self.append(from, now + delay, wire);
        if (faults and sequence % 5 == 1) try self.append(from, now + delay + 25, wire);
    }

    fn deliver(self: *Network, pair: *Pair, now: u64) !void {
        var index: usize = 0;
        while (index < self.pending) {
            const packet = self.packets[index];
            if (packet.due > now) {
                index += 1;
                continue;
            }
            self.pending -= 1;
            self.packets[index] = self.packets[self.pending];
            const wire = packet.bytes[0..packet.len];
            pair.ends[1 - packet.from].accept(wire) catch |err| switch (err) {
                error.Replay => {
                    self.replayed[packet.from] += 1;
                    continue;
                },
                else => return err,
            };
            const counter = std.mem.readInt(u64, wire[8..16], .little);
            if (counter < self.highest[packet.from]) self.reordered[packet.from] += 1;
            self.highest[packet.from] = @max(self.highest[packet.from], counter);
        }
    }
};

fn fragment(from: usize, serial: usize) [17]u8 {
    var result: [17]u8 = undefined;
    result[0] = @intCast(from);
    std.mem.writeInt(u64, result[1..9], serial, .little);
    std.mem.writeInt(u64, result[9..17], serial * 31337 + from, .little);
    return result;
}

fn simulate(suite: frame.Suite) !void {
    const count = 3 * reliable.width + 5;
    var pair = try Pair.init(suite);
    defer pair.deinit();
    var network: Network = .{};
    var queued: [2]usize = @splat(0);
    var delivered: [2]usize = @splat(0);
    var wire: [wire_capacity]u8 = undefined;
    for (0..1_200) |step| {
        const now = step * 25;
        for (&pair.ends, 0..) |*endpoint, from| {
            while (queued[from] < count and endpoint.state.inFlight() < reliable.width) : (queued[from] += 1) {
                try endpoint.state.queue(&fragment(from, queued[from]));
            }
            // At a fixed time one send per advertised slot and one ACK are sufficient.
            for (0..reliable.width + 1) |_| {
                const datagram = (try endpoint.emit(now, &wire)) orelse break;
                try network.send(from, now, datagram);
            } else return error.SimulationEmitDidNotQuiesce;
        }
        try network.deliver(&pair, now);
        for (&pair.ends, 0..) |*endpoint, to| {
            // A bounded application pause makes the selective window differ
            // from the cumulative consumption frontier.
            if (step % 4 == to) continue;
            const from = 1 - to;
            while (endpoint.state.peek()) |bytes| {
                try e.expect(delivered[from] < count);
                try e.expectEqualSlices(u8, &fragment(from, delivered[from]), bytes);
                endpoint.state.consume();
                delivered[from] += 1;
            }
        }
        if (delivered[0] != count or delivered[1] != count or network.pending != 0 or
            pair.ends[0].state.inFlight() != 0 or pair.ends[1].state.inFlight() != 0) continue;
        for (&pair.ends, 0..) |*endpoint, side| {
            try e.expect(network.dropped[side] > 0);
            try e.expect(network.reordered[side] > 0);
            try e.expect(network.replayed[side] > 0);
            try e.expectEqual(@as(u64, count), endpoint.state.received);
            try e.expectEqual(@as(?[]const u8, null), endpoint.state.peek());
            try expectIdle(endpoint, now);
        }
        return;
    }
    return error.SimulationDidNotDrain;
}

test "peer pipe reliable drains a bounded lossy duplex simulation across three ring wraps" {
    for (suites) |suite| try simulate(suite);
}

fn lostCumulativeAck(suite: frame.Suite, side: usize) !void {
    var pair = try Pair.init(suite);
    defer pair.deinit();
    const origin = &pair.ends[side];
    const destination = &pair.ends[1 - side];
    var wire: [wire_capacity]u8 = undefined;
    var delayed: [wire_capacity]u8 = undefined;

    try origin.state.queue("first");
    try origin.state.queue("second");
    _ = try emitRequired(origin, 0, &wire); // Drop the first data datagram.
    const second = try emitRequired(origin, 0, &wire);
    try destination.accept(second);
    try e.expectError(error.Replay, destination.accept(second));
    try e.expectEqual(@as(?[]const u8, null), destination.state.peek());
    try origin.accept(try emitRequired(destination, 0, &wire));
    try e.expectEqual(@as(u32, 0b10), origin.state.peer_held);
    try e.expectEqual(@as(?u64, 100), origin.state.nextWake());
    try e.expectEqual(@as(?[]const u8, null), try origin.emit(99, &wire));

    const retry = try emitRequired(origin, 100, &wire);
    try e.expectEqual(@as(u64, 2), std.mem.readInt(u64, retry[8..16], .little));
    try destination.accept(retry);
    try origin.accept(try emitRequired(destination, 100, &wire));
    try e.expectEqual(@as(u32, 0b11), origin.state.peer_held);
    try e.expectEqual(@as(u64, 2), origin.state.inFlight());
    try take(&destination.state, "first");
    const old_ack = try emitRequired(destination, 100, &delayed);
    try take(&destination.state, "second");
    _ = try emitRequired(destination, 100, &wire); // Drop the final cumulative ACK.
    try expectIdle(destination, 100);

    try e.expectEqual(@as(?u64, 300), origin.state.nextWake());
    try e.expectEqual(@as(?[]const u8, null), try origin.emit(299, &wire));
    const probe = try emitRequired(origin, 300, &wire);
    try e.expectEqual(@as(u64, 3), std.mem.readInt(u64, probe[8..16], .little));
    try destination.accept(probe);
    try e.expectEqual(@as(?[]const u8, null), destination.state.peek());
    try origin.accept(try emitRequired(destination, 300, &wire));
    try e.expectEqual(@as(u64, 0), origin.state.inFlight());
    try origin.accept(old_ack);
    try e.expectEqual(@as(u64, 2), origin.state.start);
    try e.expectEqual(@as(u32, 0), origin.state.peer_held);
    try expectIdle(origin, 300);
    try expectIdle(destination, 300);
}

test "peer pipe reliable probes after losing the final cumulative ACK and ignores older ACKs" {
    for (suites) |suite| for (0..2) |side| try lostCumulativeAck(suite, side);
}

fn control(sender: *frame.Sender, to: *Endpoint, serial: ?u64, delivered: u64, held: u32, data: []const u8) !void {
    // Encode a valid carrier around the selected reliability fields. The
    // receiving reducer must validate these fields after authentication.
    var bytes: [reliable.header_len + reliable.max_fragment]u8 = undefined;
    bytes[0..4].* = .{ 1, @intFromBool(serial != null), 0, 0 };
    std.mem.writeInt(u64, bytes[4..12], serial orelse 0, .little);
    std.mem.writeInt(u64, bytes[12..20], delivered, .little);
    std.mem.writeInt(u32, bytes[20..24], held, .little);
    @memcpy(bytes[reliable.header_len..][0..data.len], data);
    var wire: [wire_capacity]u8 = undefined;
    try to.accept(try sender.seal(bytes[0 .. reliable.header_len + data.len], &wire));
}

test "peer pipe reliable queue and emit refuse without spending slots or carrier counters" {
    for (suites) |suite| {
        var pair = try Pair.init(suite);
        defer pair.deinit();
        const origin = &pair.ends[0];
        const destination = &pair.ends[1];
        const oversized: [reliable.max_fragment + 1]u8 = @splat(0x73);
        try e.expectError(error.BadDatagram, origin.state.queue(&oversized));
        try e.expectError(error.BadDatagram, origin.state.queue(""));
        try e.expectEqual(@as(u64, 0), origin.state.inFlight());
        const largest = oversized[0..reliable.max_fragment];
        try origin.state.queueAdmitted(largest, .bootstrap);
        try e.expectEqual(reliable.Admission.bootstrap, origin.state.pending(0).?.admission);
        for (1..reliable.width) |_| try origin.state.queue("queued");
        try e.expectError(error.WindowFull, origin.state.queue("excess"));
        try e.expectEqual(@as(u64, reliable.width), origin.state.inFlight());

        var wire: [wire_capacity]u8 = undefined;
        try e.expectError(error.OutputTooSmall, origin.emit(25, wire[0 .. wire_capacity - 1]));
        try e.expectEqual(@as(u64, 0), origin.sender.next_counter);
        try e.expectEqual(@as(u64, 0), origin.state.sent);
        const first = try emitRequired(origin, 25, &wire);
        try e.expectEqual(@as(usize, wire_capacity), first.len);
        try e.expectEqual(@as(u64, 0), std.mem.readInt(u64, first[8..16], .little));
        try destination.accept(first);
        try e.expectError(error.TimeReversed, origin.emit(24, &wire));
        try e.expectEqual(@as(u64, 1), origin.sender.next_counter);
        try e.expectEqual(@as(u64, 1), origin.state.sent);
        try e.expectEqual(@as(u64, 25), origin.state.last_tick);
        try take(&destination.state, largest);
        try origin.accept(try emitRequired(destination, 25, &wire));
        try origin.state.queue("one slot reopened");
        try e.expectEqual(reliable.Admission.ordinary, origin.state.tx[0].admission);
        try e.expectEqual(reliable.Admission.ordinary, origin.state.pending(25).?.admission);
        try e.expectEqual(@as(u64, reliable.width), origin.state.inFlight());
    }
}

test "peer pipe reliable refuses ACKs naming queued unsent fragments" {
    for (suites) |suite| {
        var pair = try Pair.init(suite);
        defer pair.deinit();
        const origin = &pair.ends[0];
        const destination = &pair.ends[1];
        try origin.state.queue("sent");
        try origin.state.queue("unsent");
        var wire: [wire_capacity]u8 = undefined;
        try destination.accept(try emitRequired(origin, 0, &wire));

        // Inspect the reducer after each refusal. A real caller terminates
        // the life on an invalid authenticated reliability record.
        try e.expectError(error.InvalidAcknowledgment, control(&destination.sender, origin, null, 2, 0, ""));
        try e.expectError(error.InvalidAcknowledgment, control(&destination.sender, origin, null, 0, 0b10, ""));
        try e.expectError(error.InvalidAcknowledgment, control(&destination.sender, origin, null, 1, 0b1, ""));
        try e.expectEqual(@as(u64, 0), origin.state.start);
        try e.expectEqual(@as(u32, 0), origin.state.peer_held);
        try e.expectEqual(@as(u64, 2), origin.state.inFlight());
        try origin.accept(try emitRequired(destination, 0, &wire));
        try e.expectEqual(@as(u32, 1), origin.state.peer_held);
        try take(&destination.state, "sent");
        try origin.accept(try emitRequired(destination, 0, &wire));
        try e.expectEqual(@as(u64, 1), origin.state.start);
        try e.expectEqual(@as(u64, 1), origin.state.inFlight());
    }
}

test "peer pipe reliable refuses outside-window data and conflicting buffered content" {
    for (suites) |suite| {
        var pair = try Pair.init(suite);
        defer pair.deinit();
        const origin = &pair.ends[0];
        const destination = &pair.ends[1];
        const edge = reliable.width - 1;
        try e.expectError(error.OutsideWindow, control(&origin.sender, destination, edge + 1, 0, 0, "outside"));
        try e.expectEqual(@as(u32, 0), destination.state.held);
        try e.expect(!destination.state.acknowledge);
        try control(&origin.sender, destination, edge, 0, 0, "at edge");
        try control(&origin.sender, destination, edge, 0, 0, "at edge");
        try e.expectError(error.ConflictingDatagram, control(&origin.sender, destination, edge, 0, 0, "conflict"));
        try e.expectEqual(@as(u32, 1) << edge, destination.state.held);
        try e.expectEqual(@as(?[]const u8, null), destination.state.peek());
        for (0..edge) |serial| {
            try control(&origin.sender, destination, serial, 0, 0, &fragment(0, serial));
            try take(&destination.state, &fragment(0, serial));
        }
        try take(&destination.state, "at edge");
        try e.expectEqual(@as(?[]const u8, null), destination.state.peek());
        try e.expectEqual(@as(u32, 0), destination.state.held);
    }
}
