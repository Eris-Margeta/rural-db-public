//! Inactive row-segment codec. Pure buffers only; no warehouse I/O.
const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const magic = "RURALSEG".*;
pub const format_version: u16 = 1;
pub const header_length: u16 = 96;
pub const header_size: usize = 96;
pub const checksum_size: usize = 32;
pub const max_segment_payload: usize = 4 * 1024 * 1024;
pub const max_rows_per_segment: u32 = 20_000;

pub const Header = struct {
    store_id: [16]u8,
    generation: u64,
    schema_routing_id: u64,
    event_time_start_ms: i64,
    event_time_end_ms: i64,
    sequence_start: u64,
    sequence_end_exclusive: u64,
    row_count: u32,
    payload_length: u32,
};

pub const Decoded = struct {
    header: Header,
    /// Borrows caller input; shares its lifetime.
    payload: []const u8,
};

pub const DecodeError = error{
    Incomplete,
    InvalidMagic,
    UnsupportedVersion,
    HeaderLengthMismatch,
    NonZeroReserved,
    InvalidTimeRange,
    InvalidSequenceRange,
    LengthOverflow,
    CountMismatch,
    ChecksumMismatch,
    PayloadTooLarge,
};

pub fn decodeHeader(bytes: []const u8) DecodeError!Header {
    if (bytes.len < header_size) return error.Incomplete;
    if (!std.mem.eql(u8, bytes[0..8], &magic)) return error.InvalidMagic;
    const version = std.mem.readInt(u16, bytes[8..10], .little);
    if (version != format_version) return error.UnsupportedVersion;
    const hlen = std.mem.readInt(u16, bytes[10..12], .little);
    if (hlen != header_length) return error.HeaderLengthMismatch;
    if (std.mem.readInt(u32, bytes[12..16], .little) != 0) return error.NonZeroReserved;
    var header: Header = .{
        .store_id = undefined,
        .generation = std.mem.readInt(u64, bytes[32..40], .little),
        .schema_routing_id = std.mem.readInt(u64, bytes[40..48], .little),
        .event_time_start_ms = std.mem.readInt(i64, bytes[48..56], .little),
        .event_time_end_ms = std.mem.readInt(i64, bytes[56..64], .little),
        .sequence_start = std.mem.readInt(u64, bytes[64..72], .little),
        .sequence_end_exclusive = std.mem.readInt(u64, bytes[72..80], .little),
        .row_count = std.mem.readInt(u32, bytes[80..84], .little),
        .payload_length = std.mem.readInt(u32, bytes[84..88], .little),
    };
    @memcpy(&header.store_id, bytes[16..32]);
    if (std.mem.readInt(u64, bytes[88..96], .little) != 0) return error.NonZeroReserved;
    if (header.event_time_end_ms <= header.event_time_start_ms) return error.InvalidTimeRange;
    if (header.sequence_end_exclusive < header.sequence_start) return error.InvalidSequenceRange;
    if (header.payload_length > max_segment_payload) return error.LengthOverflow;
    if (header.row_count > max_rows_per_segment) return error.CountMismatch;
    return header;
}

pub fn decode(bytes: []const u8) DecodeError!Decoded {
    const header = try decodeHeader(bytes);
    const payload_len: usize = header.payload_length;
    const total = std.math.add(usize, header_size, payload_len) catch return error.LengthOverflow;
    const with_checksum = std.math.add(usize, total, checksum_size) catch return error.LengthOverflow;
    if (bytes.len < with_checksum) return error.Incomplete;
    if (bytes.len != with_checksum) return error.Incomplete;
    if (header.row_count > 0 and payload_len == 0) return error.CountMismatch;
    if (header.row_count == 0 and payload_len != 0) return error.CountMismatch;
    var hasher = Sha256.init(.{});
    hasher.update(bytes[0..total]);
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    if (!std.mem.eql(u8, bytes[total..][0..32], &digest)) return error.ChecksumMismatch;
    return .{ .header = header, .payload = bytes[header_size..total] };
}

pub fn refuseOversizedPayload(requested_payload_length: usize) DecodeError!void {
    if (requested_payload_length > max_segment_payload) return error.PayloadTooLarge;
}
