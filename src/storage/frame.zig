//! Bounded, deterministic framing for an opaque log payload.
//!
//! This module performs no I/O, allocation during decode, replay, sequence
//! validation, or tail repair. A valid checksum does not establish that a frame
//! was committed, acknowledged, or written by an authorized party.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const magic = "RURALWAL".*;
pub const format_version: u16 = 1;
pub const header_size: usize = 64;
pub const semantic_header_size: usize = 32;

pub const RecordKind = enum(u16) {
    transaction = 1,
    checkpoint = 2,
    catalog = 3,
};

pub const Frame = struct {
    kind: RecordKind,
    sequence: u64,
    payload: []const u8,
};

pub const Decoded = struct {
    /// The payload borrows the caller's input and shares its lifetime.
    frame: Frame,
    /// Exactly one frame's length; remaining input is not examined.
    consumed: usize,
};

pub const EncodeError = Allocator.Error || error{
    PayloadTooLarge,
    LengthOverflow,
};

pub const DecodeError = error{
    Incomplete,
    InvalidMagic,
    UnsupportedVersion,
    InvalidKind,
    NonZeroReserved,
    PayloadTooLarge,
    LengthOverflow,
    ChecksumMismatch,
};

/// Returns one owned frame. The caller must free the result with `allocator`.
/// Payload limits and length arithmetic are checked before allocating.
pub fn encode(allocator: Allocator, frame: Frame, max_payload: usize) EncodeError![]u8 {
    if (frame.payload.len > max_payload) return error.PayloadTooLarge;
    const payload_length = std.math.cast(u64, frame.payload.len) orelse
        return error.LengthOverflow;
    const total_length = std.math.add(usize, header_size, frame.payload.len) catch
        return error.LengthOverflow;

    const output = try allocator.alloc(u8, total_length);
    @memcpy(output[0..8], &magic);
    std.mem.writeInt(u16, output[8..10], format_version, .little);
    std.mem.writeInt(u16, output[10..12], @intFromEnum(frame.kind), .little);
    std.mem.writeInt(u32, output[12..16], 0, .little);
    std.mem.writeInt(u64, output[16..24], frame.sequence, .little);
    std.mem.writeInt(u64, output[24..32], payload_length, .little);
    @memcpy(output[header_size..], frame.payload);
    const digest = checksum(output[0..semantic_header_size], output[header_size..]);
    @memcpy(output[semantic_header_size..header_size], &digest);
    return output;
}

pub const HeaderFields = struct {
    kind: RecordKind,
    sequence: u64,
    payload_length: usize,
};

/// Header fields only. Payload bytes and the stored checksum are not examined.
/// A full frame still needs `decode` (or a streaming checksum over the payload).
pub fn inspectHeader(input: []const u8, max_payload: usize) DecodeError!HeaderFields {
    const magic_bytes = @min(input.len, magic.len);
    if (!std.mem.eql(u8, input[0..magic_bytes], magic[0..magic_bytes])) {
        return error.InvalidMagic;
    }
    if (input.len < 10) return error.Incomplete;
    if (std.mem.readInt(u16, input[8..10], .little) != format_version) {
        return error.UnsupportedVersion;
    }
    if (input.len < 12) return error.Incomplete;
    const kind: RecordKind = switch (std.mem.readInt(u16, input[10..12], .little)) {
        1 => .transaction,
        2 => .checkpoint,
        3 => .catalog,
        else => return error.InvalidKind,
    };
    if (input.len < 16) return error.Incomplete;
    if (std.mem.readInt(u32, input[12..16], .little) != 0) {
        return error.NonZeroReserved;
    }
    if (input.len < semantic_header_size) return error.Incomplete;

    const payload_length = std.math.cast(
        usize,
        std.mem.readInt(u64, input[24..32], .little),
    ) orelse return error.LengthOverflow;
    if (payload_length > max_payload) return error.PayloadTooLarge;
    _ = std.math.add(usize, header_size, payload_length) catch return error.LengthOverflow;
    if (input.len < header_size) return error.Incomplete;
    return .{
        .kind = kind,
        .sequence = std.mem.readInt(u64, input[16..24], .little),
        .payload_length = payload_length,
    };
}

/// SHA-256 over the 32-byte semantic header and then the payload, in chunks.
pub const PayloadChecksum = struct {
    hasher: Sha256,

    pub fn start(semantic_header: []const u8) PayloadChecksum {
        var hasher = Sha256.init(.{});
        hasher.update(semantic_header);
        return .{ .hasher = hasher };
    }

    pub fn update(self: *PayloadChecksum, payload_chunk: []const u8) void {
        self.hasher.update(payload_chunk);
    }

    pub fn finish(self: *PayloadChecksum) [Sha256.digest_length]u8 {
        return self.hasher.finalResult();
    }
};

/// Decodes the first frame without allocating or requiring aligned input.
///
/// Incomplete means more bytes are required to decide validity; it is not
/// permission to discard a tail. Recognizable invalid prefix/header fields and
/// oversized lengths are rejected as soon as their bytes are available.
pub fn decode(input: []const u8, max_payload: usize) DecodeError!Decoded {
    const fields = try inspectHeader(input, max_payload);
    const total_length = header_size + fields.payload_length;
    if (input.len < total_length) return error.Incomplete;

    const payload = input[header_size..total_length];
    var sum = PayloadChecksum.start(input[0..semantic_header_size]);
    sum.update(payload);
    const digest = sum.finish();
    if (!std.mem.eql(u8, input[semantic_header_size..header_size], &digest)) {
        return error.ChecksumMismatch;
    }
    return .{
        .frame = .{
            .kind = fields.kind,
            .sequence = fields.sequence,
            .payload = payload,
        },
        .consumed = total_length,
    };
}

fn checksum(header: []const u8, payload: []const u8) [Sha256.digest_length]u8 {
    var sum = PayloadChecksum.start(header);
    sum.update(payload);
    return sum.finish();
}

// Independent fixture: little-endian fields followed by SHA-256(header || hello).
const fixture =
    "RURALWAL\x01\x00\x01\x00\x00\x00\x00\x00" ++
    "\x08\x07\x06\x05\x04\x03\x02\x01\x05\x00\x00\x00\x00\x00\x00\x00" ++
    "\xac\x68\xa7\xce\xb8\x1d\xec\x1e\x9c\x49\xe4\xdd\x5b\xf4\x31\x41" ++
    "\x73\xe1\x68\x1f\x9e\xab\xa3\x4c\xf8\x48\xec\xbf\x77\xfe\x42\x90" ++
    "hello";

test "exact independent framing fixture and borrowed round trip" {
    const frame: Frame = .{
        .kind = .transaction,
        .sequence = 0x0102030405060708,
        .payload = "hello",
    };
    const encoded = try encode(std.testing.allocator, frame, 5);
    defer std.testing.allocator.free(encoded);
    try std.testing.expectEqualSlices(u8, fixture, encoded);

    const decoded = try decode(encoded, 5);
    try std.testing.expectEqual(frame.kind, decoded.frame.kind);
    try std.testing.expectEqual(frame.sequence, decoded.frame.sequence);
    try std.testing.expectEqualStrings(frame.payload, decoded.frame.payload);
    try std.testing.expectEqual(encoded.len, decoded.consumed);
    try std.testing.expect(decoded.frame.payload.ptr == encoded[header_size..].ptr);
}

test "every truncation of a valid frame is incomplete" {
    for (0..fixture.len) |end| {
        try std.testing.expectError(error.Incomplete, decode(fixture[0..end], 5));
    }
    _ = try decode(fixture, 5);
}

test "empty payloads and all kinds preserve sequence extremes" {
    for ([_]RecordKind{ .transaction, .checkpoint, .catalog }) |kind| {
        for ([_]u64{ 0, 1, std.math.maxInt(u64) }) |sequence| {
            const encoded = try encode(std.testing.allocator, .{
                .kind = kind,
                .sequence = sequence,
                .payload = "",
            }, 0);
            defer std.testing.allocator.free(encoded);
            try std.testing.expectEqual(header_size, encoded.len);
            const decoded = try decode(encoded, 0);
            try std.testing.expectEqual(kind, decoded.frame.kind);
            try std.testing.expectEqual(sequence, decoded.frame.sequence);
            try std.testing.expectEqual(@as(usize, 0), decoded.frame.payload.len);
            for (0..header_size) |end| {
                try std.testing.expectError(error.Incomplete, decode(encoded[0..end], 0));
            }
        }
    }
}

test "concatenated frames decode one at a time from unaligned input" {
    const first = try encode(std.testing.allocator, .{
        .kind = .catalog,
        .sequence = 17,
        .payload = "first",
    }, 10);
    defer std.testing.allocator.free(first);
    const second = try encode(std.testing.allocator, .{
        .kind = .checkpoint,
        .sequence = 9,
        .payload = "\x00\xffsecond",
    }, 10);
    defer std.testing.allocator.free(second);
    const storage = try std.testing.allocator.alloc(u8, 1 + first.len + second.len);
    defer std.testing.allocator.free(storage);
    storage[0] = 0xff;
    @memcpy(storage[1..][0..first.len], first);
    @memcpy(storage[1 + first.len ..], second);

    const decoded_first = try decode(storage[1..], 10);
    try std.testing.expectEqual(first.len, decoded_first.consumed);
    try std.testing.expectEqualStrings("first", decoded_first.frame.payload);
    const decoded_second = try decode(storage[1 + decoded_first.consumed ..], 10);
    try std.testing.expectEqual(second.len, decoded_second.consumed);
    try std.testing.expectEqualStrings("\x00\xffsecond", decoded_second.frame.payload);
    try std.testing.expectEqual(@as(u64, 9), decoded_second.frame.sequence);
    try std.testing.expectError(error.Incomplete, decode(storage[storage.len..], 10));
}

test "complete frame does not consume or validate an incomplete successor" {
    var input: [fixture.len + 7]u8 = undefined;
    @memcpy(input[0..fixture.len], fixture);
    @memcpy(input[fixture.len..], "RURALWA");
    const decoded = try decode(&input, 5);
    try std.testing.expectEqual(fixture.len, decoded.consumed);
    try std.testing.expectError(error.Incomplete, decode(input[decoded.consumed..], 5));
    input[fixture.len] = 0;
    _ = try decode(&input, 5);
    try std.testing.expectError(error.InvalidMagic, decode(input[decoded.consumed..], 5));
}

test "known invalid prefix and header fields are rejected early" {
    try std.testing.expectError(error.InvalidMagic, decode("RUx", 5));
    var input: [fixture.len]u8 = fixture.*;
    std.mem.writeInt(u16, input[8..10], 2, .little);
    try std.testing.expectError(error.UnsupportedVersion, decode(input[0..10], 5));
    input = fixture.*;
    std.mem.writeInt(u16, input[10..12], 0xffff, .little);
    try std.testing.expectError(error.InvalidKind, decode(input[0..12], 5));
    input = fixture.*;
    std.mem.writeInt(u32, input[12..16], 1, .little);
    try std.testing.expectError(error.NonZeroReserved, decode(input[0..16], 5));
}

test "payload bounds are enforced before encode allocation or decode buffering" {
    try std.testing.expectError(error.PayloadTooLarge, encode(std.testing.failing_allocator, .{
        .kind = .transaction,
        .sequence = 1,
        .payload = "hello",
    }, 4));
    try std.testing.expectError(error.PayloadTooLarge, decode(fixture[0..32], 4));
    try std.testing.expectError(error.PayloadTooLarge, decode(fixture, 4));
    _ = try decode(fixture, 5);
}

test "unrepresentable frame lengths are rejected without slicing or allocation" {
    var input: [header_size]u8 = undefined;
    @memcpy(&input, fixture[0..header_size]);
    std.mem.writeInt(u64, input[24..32], std.math.maxInt(u64), .little);
    if (@bitSizeOf(usize) == 64) {
        try std.testing.expectError(error.PayloadTooLarge, decode(&input, 16));
        try std.testing.expectError(error.LengthOverflow, decode(&input, std.math.maxInt(usize)));
    } else if (@bitSizeOf(usize) < 64) {
        try std.testing.expectError(error.LengthOverflow, decode(&input, 16));
        std.mem.writeInt(u64, input[24..32], std.math.maxInt(usize), .little);
        try std.testing.expectError(error.LengthOverflow, decode(&input, std.math.maxInt(usize)));
    }
}

test "semantic header payload and checksum mutations cannot be accepted" {
    for (0..fixture.len) |byte_index| {
        for (0..8) |bit_index| {
            var input: [fixture.len]u8 = fixture.*;
            input[byte_index] ^= @as(u8, 1) << @as(u3, @intCast(bit_index));
            if (decode(&input, 1024)) |_| {
                return error.MutatedFrameAccepted;
            } else |_| {}
        }
    }
}

test "sequence kind payload and shorter length changes invalidate the checksum" {
    for ([_]usize{ 16, 23, 32, 63, 64, fixture.len - 1 }) |byte_index| {
        var input: [fixture.len]u8 = fixture.*;
        input[byte_index] ^= 1;
        try std.testing.expectError(error.ChecksumMismatch, decode(&input, 5));
    }
    var input: [fixture.len]u8 = fixture.*;
    std.mem.writeInt(u16, input[10..12], @intFromEnum(RecordKind.catalog), .little);
    try std.testing.expectError(error.ChecksumMismatch, decode(&input, 5));
    input = fixture.*;
    std.mem.writeInt(u64, input[24..32], 4, .little);
    try std.testing.expectError(error.ChecksumMismatch, decode(&input, 5));
}

test "encode allocation failure propagates without leaks" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(allocator: Allocator) !void {
            const encoded = try encode(allocator, .{
                .kind = .transaction,
                .sequence = 1,
                .payload = "payload",
            }, 7);
            defer allocator.free(encoded);
            const decoded = try decode(encoded, 7);
            try std.testing.expectEqualStrings("payload", decoded.frame.payload);
        }
    }.run, .{});
}

test "inspectHeader reports Incomplete for every truncated fixture header" {
    for (0..header_size) |end| {
        try std.testing.expectError(error.Incomplete, inspectHeader(fixture[0..end], 5));
    }
    const fields = try inspectHeader(fixture[0..header_size], 5);
    try std.testing.expectEqual(.transaction, fields.kind);
    try std.testing.expectEqual(@as(u64, 0x0102030405060708), fields.sequence);
    try std.testing.expectEqual(@as(usize, 5), fields.payload_length);
}

test "inspectHeader reports Incomplete for every truncated empty-payload header" {
    const encoded = try encode(std.testing.allocator, .{
        .kind = .transaction,
        .sequence = 0x0102030405060708,
        .payload = "",
    }, 0);
    defer std.testing.allocator.free(encoded);
    try std.testing.expectEqual(header_size, encoded.len);
    for (0..header_size) |end| {
        try std.testing.expectError(error.Incomplete, inspectHeader(encoded[0..end], 0));
    }
    const fields = try inspectHeader(encoded[0..header_size], 0);
    try std.testing.expectEqual(.transaction, fields.kind);
    try std.testing.expectEqual(@as(u64, 0x0102030405060708), fields.sequence);
    try std.testing.expectEqual(@as(usize, 0), fields.payload_length);
}
