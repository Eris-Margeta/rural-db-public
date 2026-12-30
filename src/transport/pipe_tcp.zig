//! Bounded TCP stream framing for RURAL pipe handshake and transport packets.
const std = @import("std");
const flights = @import("pipe_flights.zig");

const prefix_len = 4;
const data_header_len = 4;
pub const max_packet_len = prefix_len + 16384;

pub const Expect = enum { hello, welcome_or_cookie, data };
pub const Feed = struct { used: usize, packet: ?[]const u8 };
pub const FramingError = flights.WireError || error{ Closed, UnexpectedPhase, TruncatedPacket };

pub const Decoder = struct {
    buffer: [max_packet_len]u8 = undefined,
    have: usize = 0,
    phase: ?Expect = null,
    closed: bool = false,

    /// Consumes at most one packet. The packet view is valid until the next
    /// operation on this decoder. Data packets include their length prefix.
    pub fn feed(self: *Decoder, expected: Expect, input: []const u8) FramingError!Feed {
        errdefer self.closed = true;
        try self.checkPhase(expected);
        var used: usize = 0;
        while (true) {
            const target = try self.targetLen(expected);
            if (self.have == target) return .{ .used = used, .packet = try self.finish(expected) };
            const n = @min(target - self.have, input.len - used);
            if (n == 0) return .{ .used = used, .packet = null };
            @memcpy(self.buffer[self.have..][0..n], input[used..][0..n]);
            self.have += n;
            used += n;
            self.phase = expected;
        }
    }

    /// Reads one packet, retaining any following bytes in the same Reader.
    /// A null result denotes clean EOF between packets. A partial packet or
    /// read failure fences the decoder. The view has the same lifetime as feed.
    pub fn read(self: *Decoder, expected: Expect, reader: *std.Io.Reader) (FramingError || std.Io.Reader.ShortError)!?[]const u8 {
        errdefer self.closed = true;
        try self.checkPhase(expected);
        while (true) {
            const target = try self.targetLen(expected);
            if (self.have == target) return try self.finish(expected);
            const dest = self.buffer[self.have..target];
            const n = try reader.readSliceShort(dest);
            self.have += n;
            if (n < dest.len) {
                try self.eof();
                return null;
            }
            self.phase = expected;
        }
    }

    /// Marks the stream closed. An EOF in a partial packet is a framing error.
    pub fn eof(self: *Decoder) FramingError!void {
        if (self.closed) return error.Closed;
        self.closed = true;
        if (self.have != 0) return error.TruncatedPacket;
    }

    fn checkPhase(self: *const Decoder, expected: Expect) FramingError!void {
        if (self.closed) return error.Closed;
        if (self.phase) |phase| {
            if (phase != expected) return error.UnexpectedPhase;
        }
    }

    fn targetLen(self: *const Decoder, expected: Expect) FramingError!usize {
        const head = headLen(expected);
        if (self.have < head) return head;
        const total = try packetLen(expected, self.buffer[0..head]);
        if (expected == .data) {
            const end = prefix_len + data_header_len;
            if (self.have == prefix_len) return prefix_len + 1;
            if (self.buffer[prefix_len] != 4) return error.InvalidKind;
            if (self.have < end) return end;
            try validateDataHeader(self.buffer[prefix_len..end]);
        }
        return total;
    }

    fn finish(self: *Decoder, expected: Expect) FramingError![]const u8 {
        const packet = self.buffer[0..self.have];
        try validateFlight(expected, packet);
        self.have = 0;
        self.phase = null;
        return packet;
    }
};

/// Validates the framing, writes one complete packet, and flushes it. A write
/// or flush error can leave a partial packet on the stream. Discard it then.
pub fn write(expected: Expect, writer: *std.Io.Writer, packet: []const u8) (FramingError || std.Io.Writer.Error)!void {
    const head = headLen(expected);
    if (packet.len < head) return error.InvalidLength;
    if (packet.len != try packetLen(expected, packet[0..head])) return error.InvalidLength;
    if (expected == .data) try validateDataHeader(packet[prefix_len..][0..data_header_len]);
    try validateFlight(expected, packet);
    try writer.writeAll(packet);
    try writer.flush();
}

fn headLen(expected: Expect) usize {
    return if (expected == .data) prefix_len else 1;
}

fn packetLen(expected: Expect, head: []const u8) FramingError!usize {
    return switch (expected) {
        .hello => if (head[0] == @intFromEnum(flights.Kind.hello)) flights.hello_len else error.InvalidKind,
        .welcome_or_cookie => switch (head[0]) {
            @intFromEnum(flights.Kind.welcome) => flights.welcome_len,
            @intFromEnum(flights.Kind.cookie) => flights.cookie_len,
            else => error.InvalidKind,
        },
        .data => switch (std.mem.readInt(u32, head[0..prefix_len], .little)) {
            4096 => prefix_len + 4096,
            16384 => max_packet_len,
            else => error.InvalidLength,
        },
    };
}

fn validateDataHeader(header: *const [data_header_len]u8) FramingError!void {
    if (header[0] != 4) return error.InvalidKind;
    if (!std.mem.allEqual(u8, header[1..], 0)) return error.NonzeroReserved;
}

fn validateFlight(expected: Expect, packet: []const u8) FramingError!void {
    switch (expected) {
        .hello => _ = try flights.Hello.decode(packet),
        .welcome_or_cookie => if (packet[0] == @intFromEnum(flights.Kind.welcome)) {
            _ = try flights.Welcome.decode(packet);
        } else {
            _ = try flights.Cookie.decode(packet);
        },
        .data => {},
    }
}
