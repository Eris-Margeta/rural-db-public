const std = @import("std");
const tcp = @import("transport/pipe_tcp.zig");
const flights = @import("transport/pipe_flights.zig");
const t = std.testing;

// Synthetic framing vectors. The data body is opaque to the TCP decoder.
const hello = [_]u8{ 1, 1, 0, 0, 4, 3, 2, 1 } ++ [_]u8{0x91} ** (flights.hello_len - 8);
const welcome = [_]u8{ 2, 2, 0, 0, 3, 2, 1, 9, 4, 3, 2, 1 } ++ [_]u8{0x92} ** (flights.welcome_len - 12);
const cookie = [_]u8{ 3, 0, 0, 0, 4, 3, 2, 1 } ++ [_]u8{0x93} ** (flights.cookie_len - 8);
const small = [_]u8{ 0, 16, 0, 0, 4, 0, 0, 0 } ++ [_]u8{0x94} ** (4096 - 4);
const large = [_]u8{ 0, 64, 0, 0, 4, 0, 0, 0 } ++ [_]u8{0x95} ** (16384 - 4);

fn expectAllSplits(expected: tcp.Expect, packet: []const u8) !void {
    for (0..packet.len + 1) |split| {
        var decoder: tcp.Decoder = .{};
        const first = try decoder.feed(expected, packet[0..split]);
        try t.expectEqual(split, first.used);
        if (split == packet.len) {
            try t.expectEqualSlices(u8, packet, first.packet.?);
        } else {
            try t.expect(first.packet == null);
            const rest = try decoder.feed(expected, packet[split..]);
            try t.expectEqual(packet.len - split, rest.used);
            try t.expectEqualSlices(u8, packet, rest.packet.?);
        }
        try decoder.eof();
    }
}

test "peer pipe tcp decoder accepts every split point" {
    try expectAllSplits(.hello, &hello);
    try expectAllSplits(.welcome_or_cookie, &welcome);
    try expectAllSplits(.welcome_or_cookie, &cookie);
    try expectAllSplits(.data, &small);
    try expectAllSplits(.data, &large);
}

test "peer pipe tcp decoder leaves coalesced packets for the caller" {
    const stream = cookie ++ welcome ++ small ++ large;
    var decoder: tcp.Decoder = .{};
    var remaining: []const u8 = &stream;
    for ([_]tcp.Expect{ .welcome_or_cookie, .welcome_or_cookie, .data, .data }, [_][]const u8{ &cookie, &welcome, &small, &large }) |phase, packet| {
        const result = try decoder.feed(phase, remaining);
        try t.expectEqual(packet.len, result.used);
        try t.expectEqualSlices(u8, packet, result.packet.?);
        remaining = remaining[result.used..];
    }
    try t.expectEqual(0, remaining.len);
    try decoder.eof();
}

test "peer pipe tcp decoder rejects invalid phase and cannot resynchronize" {
    var decoder: tcp.Decoder = .{};
    const first = try decoder.feed(.welcome_or_cookie, &.{});
    try t.expect(first.packet == null);
    _ = try decoder.feed(.hello, hello[0..1]);
    try t.expectError(error.UnexpectedPhase, decoder.feed(.welcome_or_cookie, &cookie));
    try t.expectError(error.Closed, decoder.feed(.hello, hello[1..]));

    decoder = .{};
    try t.expectError(error.InvalidKind, decoder.feed(.hello, &welcome));
    try t.expectError(error.Closed, decoder.feed(.hello, &hello));

    decoder = .{};
    try t.expectError(error.InvalidLength, decoder.feed(.data, &hello));
    try t.expectError(error.Closed, decoder.feed(.data, &small));
}

fn expectRejected(failure: tcp.FramingError, expected: tcp.Expect, wire: []const u8) !void {
    var decoder: tcp.Decoder = .{};
    try t.expectError(failure, decoder.feed(expected, wire));
    try t.expectError(error.Closed, decoder.feed(expected, &.{}));
}

test "peer pipe tcp rejects malformed flight fields and data headers" {
    var bad_hello = hello;
    bad_hello[1] = 0x7f;
    try expectRejected(error.InvalidSuite, .hello, &bad_hello);
    var bad_cookie = cookie;
    bad_cookie[1] = 1;
    try expectRejected(error.NonzeroReserved, .welcome_or_cookie, &bad_cookie);
    var bad_welcome = welcome;
    @memset(bad_welcome[8..12], 0);
    try expectRejected(error.ZeroIndex, .welcome_or_cookie, &bad_welcome);

    for ([_][4]u8{ .{ 0, 0, 0, 0 }, .{ 0, 4, 0, 0 }, .{ 0, 0, 16, 0 }, .{ 0xff, 0xff, 0xff, 0xff } }) |prefix| {
        try expectRejected(error.InvalidLength, .data, &prefix);
    }
    try expectRejected(error.InvalidKind, .data, &.{ 0, 16, 0, 0, 1 });
    try expectRejected(error.NonzeroReserved, .data, &.{ 0, 16, 0, 0, 4, 0, 1, 0 });
}

fn expectTruncated(expected: tcp.Expect, packet: []const u8) !void {
    for (1..packet.len) |len| {
        var decoder: tcp.Decoder = .{};
        try t.expect((try decoder.feed(expected, packet[0..len])).packet == null);
        try t.expectError(error.TruncatedPacket, decoder.eof());
        try t.expectError(error.Closed, decoder.feed(expected, packet[len..]));
    }
}

test "peer pipe tcp eof closes and detects every truncated prefix" {
    try expectTruncated(.hello, &hello);
    try expectTruncated(.welcome_or_cookie, &welcome);
    try expectTruncated(.welcome_or_cookie, &cookie);
    try expectTruncated(.data, &small);
    try expectTruncated(.data, &large);

    var decoder: tcp.Decoder = .{};
    try decoder.eof();
    try t.expectError(error.Closed, decoder.feed(.hello, &hello));
}

const ShortReader = struct {
    remaining: []const u8,
    reader: std.Io.Reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },

    fn stream(reader: *std.Io.Reader, writer: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *ShortReader = @fieldParentPtr("reader", reader);
        if (self.remaining.len == 0) return error.EndOfStream;
        const n = try writer.write(limit.sliceConst(self.remaining[0..@min(self.remaining.len, 3)]));
        self.remaining = self.remaining[n..];
        return n;
    }
};

test "peer pipe tcp blocking reader copes with short reads and EOF" {
    const coalesced = cookie ++ welcome ++ small;
    var source: ShortReader = .{ .remaining = &coalesced };
    var decoder: tcp.Decoder = .{};
    try t.expectEqualSlices(u8, &cookie, (try decoder.read(.welcome_or_cookie, &source.reader)).?);
    try t.expectEqualSlices(u8, &welcome, (try decoder.read(.welcome_or_cookie, &source.reader)).?);
    try t.expectEqualSlices(u8, &small, (try decoder.read(.data, &source.reader)).?);
    try t.expect((try decoder.read(.data, &source.reader)) == null);
    try t.expectError(error.Closed, decoder.read(.data, &source.reader));

    for ([_]usize{ 1, 4, 5, 8, small.len - 1 }) |len| {
        decoder = .{};
        source = .{ .remaining = small[0..len] };
        try t.expectError(error.TruncatedPacket, decoder.read(.data, &source.reader));
        try t.expectError(error.Closed, decoder.read(.data, &source.reader));
    }
}

test "peer pipe tcp reader completes a partial feed without consuming its successor" {
    const next = cookie[5..] ++ welcome;
    var reader: std.Io.Reader = .fixed(next);
    var decoder: tcp.Decoder = .{};
    _ = try decoder.feed(.welcome_or_cookie, cookie[0..5]);
    try t.expectEqualSlices(u8, &cookie, (try decoder.read(.welcome_or_cookie, &reader)).?);
    try t.expectEqualSlices(u8, &welcome, (try decoder.read(.welcome_or_cookie, &reader)).?);
    try t.expect((try decoder.read(.data, &reader)) == null);
}

const ShortWriter = struct {
    output: [tcp.max_packet_len]u8 = undefined,
    len: usize = 0,
    writer: std.Io.Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },

    fn drain(writer: *std.Io.Writer, data: []const []const u8, _: usize) std.Io.Writer.Error!usize {
        const self: *ShortWriter = @fieldParentPtr("writer", writer);
        const buffered = writer.buffered();
        const source = if (buffered.len != 0) buffered else data[0];
        const n = @min(source.len, 7);
        @memcpy(self.output[self.len..][0..n], source[0..n]);
        self.len += n;
        return writer.consume(n);
    }
};

test "peer pipe tcp blocking writer validates, drains short writes and flushes" {
    var sink: ShortWriter = .{};
    var buffer: [8]u8 = undefined;
    sink.writer.buffer = &buffer;
    try t.expectError(error.InvalidKind, tcp.write(.hello, &sink.writer, &cookie));
    try t.expectError(error.InvalidLength, tcp.write(.hello, &sink.writer, hello[0..1]));
    try t.expectError(error.InvalidLength, tcp.write(.data, &sink.writer, large[0..small.len]));
    try t.expectEqual(0, sink.len);
    try tcp.write(.data, &sink.writer, &large);
    try t.expectEqualSlices(u8, &large, sink.output[0..sink.len]);
    try t.expectEqual(0, sink.writer.buffered().len);
}
