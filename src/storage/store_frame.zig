//! RU-05 local store transport framing. Payloads are opaque here; the service
//! validates operation fields and tracks HELLO and request order per connection.

const std = @import("std");

pub const magic = "RUR1".*;
pub const header_size: usize = 40;
pub const max_frame_payload: u32 = 1 << 20;
pub const max_message_payload: u32 = 257 << 20;

pub const Kind = enum(u8) {
    request = 1,
    answer = 2,
};

pub const Operation = enum(u16) {
    hello = 0x0001,
    bye = 0x0002,
    arena_put = 0x0010,
    arena_get = 0x0011,
    arena_has = 0x0012,
    arena_put_sealed = 0x0013,
    arena_sealed_meta = 0x0014,
    arena_redact = 0x0015,
    arena_import_redaction = 0x0016,
    arena_collected = 0x0017,
    arena_put_begin = 0x0018,
    arena_put_chunk = 0x0019,
    arena_put_finish = 0x001a,
    arena_put_abort = 0x001b,
    map_empty = 0x0020,
    map_fork = 0x0021,
    map_get = 0x0022,
    map_list = 0x0023,
    map_set = 0x0024,
    map_seal = 0x0025,
    map_drop = 0x0026,
    map_get_sealed = 0x0027,
    map_diff = 0x0028,
    map_len = 0x0029,
    map_list_entries = 0x002a,
    log_append = 0x0030,
    log_append_soft = 0x0031,
    log_wait = 0x0032,
    log_durable = 0x0033,
    log_read = 0x0034,
    log_head = 0x0035,
    log_import = 0x0036,
    cas = 0x0040,
    cas_all = 0x0041,
    get_key = 0x0042,
    barrier = 0x0050,
    checkpoint = 0x0051,
    scan = 0x0052,
    snapshot = 0x0053,
    reclaim_plan = 0x0054,
    reclaim_apply = 0x0055,
    stats = 0x0056,
    open_report = 0x0057,
    refresh = 0x0058,
    is_read_only = 0x0059,
    sync_mode = 0x005a,
    _,

    /// Unknown operations are framed so the server can consume the whole
    /// request and echo its operation in an UnknownOperation answer.
    pub fn isKnown(self: Operation) bool {
        inline for (@typeInfo(Operation).@"enum".fields) |field| {
            if (@intFromEnum(self) == field.value) return true;
        }
        return false;
    }
};

pub const Metadata = struct {
    operation: Operation,
    kind: Kind,
    code: u32 = 0,
    number: u64,
    seen: u64 = 0,

    fn validate(self: Metadata) error{Malformed}!void {
        if ((self.operation == .hello) != (self.number == 0)) return error.Malformed;
        switch (self.kind) {
            .request => {
                if (self.code != 0) return error.Malformed;
                if (self.operation == .hello) {
                    if (self.seen != 0) return error.Malformed;
                } else if (self.seen >= self.number) return error.Malformed;
            },
            .answer => if (self.seen != 0 or self.code > 12) return error.Malformed,
        }
    }
};

pub const Header = struct {
    metadata: Metadata,
    length: u32,
    total: u32,

    /// Encode a frame header after `received` payload bytes of its message.
    pub fn encode(self: Header, received: u32) EncodeError![header_size]u8 {
        try self.metadata.validate();
        try checkOutgoingSize(self.metadata.kind, self.total);
        try self.validateLength(received);
        return self.encodeUnchecked();
    }

    fn encodeUnchecked(self: Header) [header_size]u8 {
        var bytes = [_]u8{0} ** header_size;
        @memcpy(bytes[0..4], &magic);
        std.mem.writeInt(u16, bytes[4..6], @intFromEnum(self.metadata.operation), .little);
        bytes[6] = @intFromEnum(self.metadata.kind);
        std.mem.writeInt(u32, bytes[8..12], self.length, .little);
        std.mem.writeInt(u32, bytes[12..16], self.metadata.code, .little);
        std.mem.writeInt(u64, bytes[16..24], self.metadata.number, .little);
        std.mem.writeInt(u64, bytes[24..32], self.metadata.seen, .little);
        std.mem.writeInt(u32, bytes[32..36], self.total, .little);
        return bytes;
    }

    fn validateLength(self: Header, received: u32) error{Malformed}!void {
        if (received % max_frame_payload != 0 or received > self.total) return error.Malformed;
        if (received == self.total and received != 0) return error.Malformed;
        if (self.length != @min(max_frame_payload, self.total - received)) return error.Malformed;
    }
};

pub const DecodeError = error{ Incomplete, VersionUnsupported, Malformed, RequestTooLarge };
pub const EncodeError = error{ Malformed, RequestTooLarge, AnswerTooLarge };

fn checkOutgoingSize(kind: Kind, size: usize) EncodeError!void {
    if (size > max_message_payload) return switch (kind) {
        .request => error.RequestTooLarge,
        .answer => error.AnswerTooLarge,
    };
}

/// Checks the header without reading payload bytes. `received` is the payload
/// already accepted for this message, zero at its start. For later fragments
/// also compare metadata and total with the first header, or use Assembler.
pub fn decodeHeader(input: []const u8, expected_kind: Kind, received: u32) DecodeError!Header {
    if (input.len < header_size) return error.Incomplete;
    if (!std.mem.eql(u8, input[0..3], magic[0..3])) return error.Malformed;
    if (input[3] != magic[3]) return error.VersionUnsupported;
    if (input[6] != @intFromEnum(expected_kind) or input[7] != 0) return error.Malformed;
    if (std.mem.readInt(u32, input[36..40], .little) != 0) return error.Malformed;

    const header: Header = .{
        .metadata = .{
            .operation = @enumFromInt(std.mem.readInt(u16, input[4..6], .little)),
            .kind = expected_kind,
            .code = std.mem.readInt(u32, input[12..16], .little),
            .number = std.mem.readInt(u64, input[16..24], .little),
            .seen = std.mem.readInt(u64, input[24..32], .little),
        },
        .length = std.mem.readInt(u32, input[8..12], .little),
        .total = std.mem.readInt(u32, input[32..36], .little),
    };
    try header.metadata.validate();
    if (header.total > max_message_payload) return switch (expected_kind) {
        .request => error.RequestTooLarge,
        .answer => error.Malformed,
    };
    try header.validateLength(received);
    return header;
}

pub const DecodedFragment = struct {
    header: Header,
    /// Borrows the caller's input.
    payload: []const u8,
    consumed: usize,
};

/// Reads one fragment and leaves any trailing input for the next call.
pub fn decodeFragment(input: []const u8, expected_kind: Kind, received: u32) DecodeError!DecodedFragment {
    const header = try decodeHeader(input, expected_kind, received);
    const end = header_size + header.length;
    if (input.len < end) return error.Incomplete;
    return .{ .header = header, .payload = input[header_size..end], .consumed = end };
}

pub const EncodedFragment = struct {
    header: [header_size]u8,
    /// Borrows the original payload supplied to Fragmenter.init.
    payload: []const u8,
};

/// Validates the whole outgoing message before emitting any fragment.
pub const Fragmenter = struct {
    metadata: Metadata,
    payload: []const u8,
    offset: usize = 0,
    done: bool = false,

    pub fn init(metadata: Metadata, payload: []const u8) EncodeError!Fragmenter {
        try metadata.validate();
        try checkOutgoingSize(metadata.kind, payload.len);
        return .{ .metadata = metadata, .payload = payload };
    }

    pub fn next(self: *Fragmenter) ?EncodedFragment {
        if (self.done) return null;
        const length = @min(max_frame_payload, self.payload.len - self.offset);
        const header: Header = .{
            .metadata = self.metadata,
            .length = @intCast(length),
            .total = @intCast(self.payload.len),
        };
        const end = self.offset + length;
        const part = self.payload[self.offset..end];
        self.offset = end;
        self.done = end == self.payload.len;
        return .{ .header = header.encodeUnchecked(), .payload = part };
    }
};

pub const Message = struct {
    metadata: Metadata,
    payload: []const u8,
};

pub const Assembly = struct {
    /// Bytes accepted from this call's input. May leave a following message.
    consumed: usize,
    /// Borrows output until the next push writes to that buffer.
    message: ?Message = null,
};

pub const AssemblyError = error{ VersionUnsupported, Malformed, RequestTooLarge, BufferTooSmall };

/// Collects one message at a time from arbitrary read boundaries. Keeps only a
/// header internally. The caller supplies payload storage without aliasing the
/// input. Discard the assembler on error.
pub const Assembler = struct {
    kind: Kind,
    output: []u8,
    header_buf: [header_size]u8 = undefined,
    header_used: usize = 0,
    first: ?Header = null,
    received: u32 = 0,
    remaining: u32 = 0,

    pub fn init(kind: Kind, output: []u8) Assembler {
        return .{ .kind = kind, .output = output };
    }

    /// The caller can detect a truncated message at end of input.
    pub fn isIdle(self: *const Assembler) bool {
        return self.header_used == 0 and self.first == null;
    }

    pub fn push(self: *Assembler, input: []const u8) AssemblyError!Assembly {
        var consumed: usize = 0;
        while (consumed < input.len) {
            if (self.header_used < header_size) {
                const count = @min(header_size - self.header_used, input.len - consumed);
                @memcpy(self.header_buf[self.header_used..][0..count], input[consumed..][0..count]);
                self.header_used += count;
                consumed += count;
                if (self.header_used < header_size) break;

                const header = decodeHeader(&self.header_buf, self.kind, self.received) catch |err| switch (err) {
                    error.Incomplete => unreachable,
                    else => |other| return other,
                };
                if (self.first) |first| {
                    if (first.total != header.total or !std.meta.eql(first.metadata, header.metadata))
                        return error.Malformed;
                } else {
                    if (header.total > self.output.len) return error.BufferTooSmall;
                    self.first = header;
                }
                self.remaining = header.length;
            }

            const count = @min(self.remaining, input.len - consumed);
            @memcpy(self.output[self.received..][0..count], input[consumed..][0..count]);
            self.received += @intCast(count);
            self.remaining -= @intCast(count);
            consumed += count;
            if (self.remaining != 0) break;

            self.header_used = 0;
            const first = self.first.?;
            if (self.received == first.total) {
                const message: Message = .{ .metadata = first.metadata, .payload = self.output[0..self.received] };
                self.first = null;
                self.received = 0;
                return .{ .consumed = consumed, .message = message };
            }
        }
        return .{ .consumed = consumed };
    }
};

// Independent wire bytes from the six worked examples in RU-05 section 11.
const examples = [_]struct { metadata: Metadata, hex: []const u8 }{
    .{
        .metadata = .{ .operation = .hello, .kind = .request, .number = 0, .seen = 0, .code = 0 },
        .hex = "525552310100010028000000000000000000000000000000000000000000000028000000000000000100010000000000" ++
            "0713958a47fdbcf636ae18bacf20a00d02030100000000000500020000000000",
    },
    .{
        .metadata = .{ .operation = .hello, .kind = .answer, .number = 0, .seen = 0, .code = 0 },
        .hex = "525552310100020051000000000000000000000000000000000000000000000051000000000000000000000001000000" ++
            "09000100bfce7906d9bb064c85a5bf681e35df5800d3efa845202e412cbed3c28cb54d540500000061746c6173000000" ++
            "00000000000000000000000000400000000000200000001000",
    },
    .{
        .metadata = .{ .operation = .log_append, .kind = .request, .number = 1, .seen = 0, .code = 0 },
        .hex = "525552313000010034000000000000000100000000000000000000000000000034000000000000000500000061746c61" ++
            "73040000006e6f746514000000323032362d31322d32365430303a30303a30305a070000007b226e223a317d",
    },
    .{
        .metadata = .{ .operation = .log_append, .kind = .answer, .number = 1, .seen = 0, .code = 0 },
        .hex = "52555231300002007f00000000000000010000000000000000000000000000007f000000000000000000000077000000" ++
            "01000000000000001220000000000000000000000000000000000000000000000000000000000000000012205be3c6aa" ++
            "d598db69b662b4520f90b84acfcb537738593b49d03c505a56b98d6a040000006e6f746514000000323032362d31322d" ++
            "32365430303a30303a30305a070000007b226e223a317d",
    },
    .{
        .metadata = .{ .operation = .cas, .kind = .request, .number = 2, .seen = 1, .code = 0 },
        .hex = "525552314000010052000000000000000200000000000000010000000000000052000000000000000900000068656164" ++
            "2f6d61696e011220e4a8217362c50ee227b44edd90ff6514582ab5f926ea6f831991fb3b7acd84b512203a198b8ffb27" ++
            "64caacf2c710eb83017c644478fcd6f4b351442b7763990cf9f7",
    },
    .{
        .metadata = .{ .operation = .cas, .kind = .answer, .number = 2, .seen = 0, .code = 6 },
        .hex = "525552314000020032000000060000000200000000000000000000000000000032000000000000000b0000004361734d" ++
            "69736d617463680112203a198b8ffb2764caacf2c710eb83017c644478fcd6f4b351442b7763990cf9f7",
    },
};

test "RU-05 frame the six RU-05 wire fixtures round trip and every truncated prefix is incomplete" {
    for (examples) |example| {
        var wire_buf: [167]u8 = undefined;
        var payload_buf: [127]u8 = undefined;
        const wire = try std.fmt.hexToBytes(&wire_buf, example.hex);
        const fragment = try decodeFragment(wire, example.metadata.kind, 0);
        try std.testing.expectEqual(wire.len, fragment.consumed);
        try std.testing.expectEqual(example.metadata, fragment.header.metadata);
        try std.testing.expectEqual(wire.len - header_size, fragment.header.total);

        var writer = try Fragmenter.init(example.metadata, wire[header_size..]);
        const written = writer.next().?;
        try std.testing.expectEqualSlices(u8, wire[0..header_size], &written.header);
        try std.testing.expectEqualSlices(u8, wire[header_size..], written.payload);
        try std.testing.expect(writer.next() == null);

        var reader = Assembler.init(example.metadata.kind, &payload_buf);
        for (0..wire.len) |end| {
            try std.testing.expectError(error.Incomplete, decodeFragment(wire[0..end], example.metadata.kind, 0));
            const streamed = try reader.push(wire[end..][0..1]);
            try std.testing.expectEqual(@as(usize, 1), streamed.consumed);
            if (end + 1 == wire.len) {
                try std.testing.expectEqual(example.metadata, streamed.message.?.metadata);
                try std.testing.expectEqualSlices(u8, fragment.payload, streamed.message.?.payload);
                try std.testing.expect(reader.isIdle());
            } else {
                try std.testing.expect(streamed.message == null);
                try std.testing.expect(!reader.isIdle());
            }
        }
    }
}

test "RU-05 frame all bits in the fixed fields are checked in every fixture" {
    const fixed_offsets = [_]usize{ 0, 1, 2, 3, 6, 7, 8, 9, 10, 11, 32, 33, 34, 35, 36, 37, 38, 39 };
    for (examples) |example| {
        var wire_buf: [167]u8 = undefined;
        const wire = try std.fmt.hexToBytes(&wire_buf, example.hex);
        for (fixed_offsets) |offset| {
            for (0..8) |bit| {
                const mask = @as(u8, 1) << @as(u3, @intCast(bit));
                wire[offset] ^= mask;
                const expected = if (offset == 3)
                    error.VersionUnsupported
                else if (offset == 35 and bit >= 5 and example.metadata.kind == .request)
                    error.RequestTooLarge
                else
                    error.Malformed;
                try std.testing.expectError(expected, decodeFragment(wire, example.metadata.kind, 0));
                wire[offset] ^= mask;
            }
        }
    }
}

test "RU-05 frame all registered operation numbers and unknown operations retain their wire value" {
    inline for (@typeInfo(Operation).@"enum".fields) |field| {
        const operation: Operation = @enumFromInt(field.value);
        for ([_]Kind{ .request, .answer }) |kind| {
            var writer = try Fragmenter.init(.{
                .operation = operation,
                .kind = kind,
                .number = if (operation == .hello) 0 else std.math.maxInt(u64),
            }, "");
            const fragment = writer.next().?;
            try std.testing.expect(operation.isKnown());
            const decoded = try decodeFragment(&fragment.header, kind, 0);
            try std.testing.expectEqual(operation, decoded.header.metadata.operation);
        }
    }

    // Proposed transaction opcodes start at 0x0100 and require negotiation.
    const unknown: Operation = @enumFromInt(0x0100);
    try std.testing.expect(!unknown.isKnown());
    var writer = try Fragmenter.init(.{
        .operation = unknown,
        .kind = .answer,
        .code = 8,
        .number = 1,
    }, "");
    const fragment = writer.next().?;
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0x01 }, fragment.header[4..6]);
    const decoded = try decodeFragment(&fragment.header, .answer, 0);
    try std.testing.expectEqual(unknown, decoded.header.metadata.operation);
}

test "RU-05 frame incorrect direction, number, code, and seen are malformed" {
    const invalid = [_]Metadata{
        .{ .operation = .hello, .kind = .request, .number = 1 },
        .{ .operation = .hello, .kind = .request, .number = 0, .seen = 1 },
        .{ .operation = .bye, .kind = .request, .number = 0 },
        .{ .operation = .bye, .kind = .request, .number = 1, .seen = 1 },
        .{ .operation = .bye, .kind = .request, .number = 1, .code = 1 },
        .{ .operation = .bye, .kind = .answer, .number = 1, .seen = 1 },
        .{ .operation = .bye, .kind = .answer, .number = 1, .code = 13 },
    };
    for (invalid) |metadata| {
        const header: Header = .{ .metadata = metadata, .length = 0, .total = 0 };
        try std.testing.expectError(error.Malformed, header.encode(0));
        try std.testing.expectError(error.Malformed, decodeHeader(&header.encodeUnchecked(), metadata.kind, 0));
    }
    const header: Header = .{
        .metadata = .{ .operation = .log_append, .kind = .answer, .number = 1 },
        .length = 0,
        .total = 0,
    };
    try std.testing.expectError(error.Malformed, decodeHeader(&try header.encode(0), .request, 0));
}

test "RU-05 frame frame and message limits are checked from the header alone" {
    var header: Header = .{
        .metadata = .{ .operation = .arena_put, .kind = .request, .number = 1 },
        .length = max_frame_payload,
        .total = max_message_payload,
    };
    _ = try decodeHeader(&try header.encode(0), .request, 0);
    header.total += 1;
    try std.testing.expectError(error.RequestTooLarge, header.encode(0));
    try std.testing.expectError(error.RequestTooLarge, decodeHeader(&header.encodeUnchecked(), .request, 0));
    var reader = Assembler.init(.request, &.{});
    try std.testing.expectError(error.RequestTooLarge, reader.push(&header.encodeUnchecked()));
    header.metadata.kind = .answer;
    try std.testing.expectError(error.AnswerTooLarge, header.encode(0));
    try std.testing.expectError(error.Malformed, decodeHeader(&header.encodeUnchecked(), .answer, 0));

    header.metadata.kind = .request;
    header.total = max_message_payload;
    header.length += 1;
    try std.testing.expectError(error.Malformed, decodeHeader(&header.encodeUnchecked(), .request, 0));
    header.length = max_frame_payload;
    try std.testing.expectError(error.Malformed, decodeHeader(&header.encodeUnchecked(), .request, 1));
    try std.testing.expectError(error.Malformed, decodeHeader(&header.encodeUnchecked(), .request, max_message_payload));
    reader = Assembler.init(.request, &.{});
    try std.testing.expectError(error.BufferTooSmall, reader.push(&header.encodeUnchecked()));
}

test "RU-05 frame fragment boundaries and input containing two consecutive messages" {
    const metadata: Metadata = .{ .operation = .arena_put, .kind = .request, .number = 7, .seen = 6 };
    const storage = try std.testing.allocator.alloc(u8, max_frame_payload + 1);
    defer std.testing.allocator.free(storage);
    @memset(storage, 0xab);
    storage[storage.len - 1] = 0xcd;
    const output = try std.testing.allocator.alloc(u8, storage.len);
    defer std.testing.allocator.free(output);

    for ([_]usize{ 0, max_frame_payload, max_frame_payload + 1 }) |size| {
        var writer = try Fragmenter.init(metadata, storage[0..size]);
        var reader = Assembler.init(.request, output);
        var received: usize = 0;
        var count: usize = 0;
        while (writer.next()) |fragment| {
            count += 1;
            const decoded_header = try decodeHeader(&fragment.header, .request, @intCast(received));
            try std.testing.expectEqual(size, decoded_header.total);
            try std.testing.expectEqual(@min(max_frame_payload, size - received), decoded_header.length);
            const first = try reader.push(&fragment.header);
            const part = if (size == 0) first else try reader.push(fragment.payload);
            try std.testing.expectEqual(header_size, first.consumed);
            received += fragment.payload.len;
            if (received == size) {
                try std.testing.expectEqual(metadata, part.message.?.metadata);
                try std.testing.expectEqualSlices(u8, storage[0..size], part.message.?.payload);
            } else try std.testing.expect(part.message == null);
        }
        try std.testing.expectEqual(@as(usize, if (size > max_frame_payload) 2 else 1), count);
        try std.testing.expect(reader.isIdle());
    }

    var bye = try Fragmenter.init(.{ .operation = .bye, .kind = .request, .number = 8 }, "");
    const bye_header = bye.next().?.header;
    const wire = bye_header ++ bye_header;
    var reader = Assembler.init(.request, &.{});
    const first = try reader.push(&wire);
    try std.testing.expectEqual(header_size, first.consumed);
    const second = try reader.push(wire[first.consumed..]);
    try std.testing.expectEqual(first.message.?.metadata, second.message.?.metadata);
    try std.testing.expectEqual(header_size, second.consumed);
}

test "RU-05 frame short final fragments and interleaved messages are rejected out of order" {
    const storage = try std.testing.allocator.alloc(u8, max_frame_payload + 1);
    defer std.testing.allocator.free(storage);
    @memset(storage, 0);
    var reader = Assembler.init(.request, storage);
    const first: Header = .{
        .metadata = .{ .operation = .arena_put, .kind = .request, .number = 7, .seen = 6 },
        .length = max_frame_payload,
        .total = max_frame_payload + 1,
    };
    var final = first;
    final.length = 1;
    const final_bytes = try final.encode(max_frame_payload);
    try std.testing.expectError(error.Malformed, reader.push(&final_bytes));

    const payload = try std.testing.allocator.alloc(u8, max_frame_payload);
    defer std.testing.allocator.free(payload);
    @memset(payload, 0x55);
    var interleaved = [_]Header{final} ** 4;
    interleaved[0].metadata.operation = .arena_get;
    interleaved[1].metadata.number += 1;
    interleaved[2].metadata.seen -= 1;
    interleaved[3].total += 2;
    interleaved[3].length += 2;
    for (interleaved) |continuation| {
        reader = Assembler.init(.request, storage);
        _ = try reader.push(&try first.encode(0));
        _ = try reader.push(payload);
        try std.testing.expectError(error.Malformed, reader.push(&try continuation.encode(max_frame_payload)));
    }
}

test "RU-05 frame seeded wire fuzz: accepted messages re-encode byte for byte" {
    var prng = std.Random.DefaultPrng.init(0x52555231);
    const random = prng.random();
    for (examples) |example| {
        var fixture_buf: [167]u8 = undefined;
        const fixture = try std.fmt.hexToBytes(&fixture_buf, example.hex);
        for (0..5000) |_| {
            var wire_buf: [167]u8 = undefined;
            var payload_buf: [127]u8 = undefined;
            @memcpy(wire_buf[0..fixture.len], fixture);
            const wire = wire_buf[0..random.intRangeAtMost(usize, 0, fixture.len)];
            if (wire.len != 0) {
                for (0..random.intRangeAtMost(usize, 0, 6)) |_| {
                    wire[random.uintLessThan(usize, wire.len)] ^= random.int(u8);
                }
            }

            var reader = Assembler.init(example.metadata.kind, &payload_buf);
            const split = random.intRangeAtMost(usize, 0, wire.len);
            var result = reader.push(wire[0..split]) catch continue;
            if (result.message == null) {
                result = reader.push(wire[split..]) catch continue;
                result.consumed += split;
            }
            const message = result.message orelse continue;
            const decoded = try decodeFragment(wire, example.metadata.kind, 0);
            try std.testing.expectEqual(decoded.consumed, result.consumed);
            var writer = try Fragmenter.init(message.metadata, message.payload);
            const fragment = writer.next().?;
            try std.testing.expectEqualSlices(u8, wire[0..header_size], &fragment.header);
            try std.testing.expectEqualSlices(u8, wire[header_size..result.consumed], fragment.payload);
        }
    }
}
