//! Inactive in-memory/on-buffer manifest codec. No durable publication.
const std = @import("std");

pub const magic = "RURALMAN".*;
pub const format_version: u16 = 1;
pub const header_length: u16 = 48;
pub const header_size: usize = 48;
pub const entry_size: usize = 64;
pub const max_entries: u32 = 256;

pub const Entry = struct {
    segment_generation: u64 = 0,
    event_time_start_ms: i64,
    event_time_end_ms: i64,
    sequence_start: u64,
    sequence_end_exclusive: u64,
    payload_sha256: [32]u8 = [_]u8{0} ** 32,
};

pub const Header = struct {
    store_id: [16]u8,
    generation: u64,
    segment_entry_count: u32,
};

pub const DecodeError = error{
    Incomplete,
    InvalidMagic,
    UnsupportedVersion,
    HeaderLengthMismatch,
    NonZeroReserved,
    TooManyEntries,
    InvalidEntryRange,
    Overlap,
    CoverageGap,
};

pub fn decodeHeader(bytes: []const u8) DecodeError!Header {
    if (bytes.len < header_size) return error.Incomplete;
    if (!std.mem.eql(u8, bytes[0..8], &magic)) return error.InvalidMagic;
    if (std.mem.readInt(u16, bytes[8..10], .little) != format_version) return error.UnsupportedVersion;
    if (std.mem.readInt(u16, bytes[10..12], .little) != header_length) return error.HeaderLengthMismatch;
    if (std.mem.readInt(u32, bytes[12..16], .little) != 0) return error.NonZeroReserved;
    var header: Header = .{
        .store_id = undefined,
        .generation = std.mem.readInt(u64, bytes[32..40], .little),
        .segment_entry_count = std.mem.readInt(u32, bytes[40..44], .little),
    };
    @memcpy(&header.store_id, bytes[16..32]);
    if (std.mem.readInt(u32, bytes[44..48], .little) != 0) return error.NonZeroReserved;
    if (header.segment_entry_count > max_entries) return error.TooManyEntries;
    return header;
}

/// Validate structured entries for a claimed exclusive sequence end (independent union oracle).
pub fn validateCoverage(entries: []const Entry, claimed_sequence_end_exclusive: ?u64) DecodeError!void {
    if (entries.len == 0) {
        if (claimed_sequence_end_exclusive) |end| if (end != 0) return error.CoverageGap;
        return;
    }
    for (entries) |e| {
        if (e.event_time_end_ms <= e.event_time_start_ms) return error.InvalidEntryRange;
        if (e.sequence_end_exclusive <= e.sequence_start) return error.InvalidEntryRange;
    }
    // Sort by sequence_start for overlap/gap checks without allocating: insertion sort on indices.
    var order: [max_entries]usize = undefined;
    const n = entries.len;
    if (n > max_entries) return error.TooManyEntries;
    for (0..n) |i| order[i] = i;
    var i: usize = 1;
    while (i < n) : (i += 1) {
        const key = order[i];
        var j = i;
        while (j > 0 and entries[order[j - 1]].sequence_start > entries[key].sequence_start) : (j -= 1) {
            order[j] = order[j - 1];
        }
        order[j] = key;
    }
    const expected_start = entries[order[0]].sequence_start;
    var cursor = entries[order[0]].sequence_end_exclusive;
    var k: usize = 1;
    while (k < n) : (k += 1) {
        const e = entries[order[k]];
        if (e.sequence_start < cursor) return error.Overlap;
        if (e.sequence_start > cursor) return error.CoverageGap;
        cursor = e.sequence_end_exclusive;
    }
    if (claimed_sequence_end_exclusive) |end| {
        if (cursor != end) return error.CoverageGap;
        if (end < expected_start) return error.CoverageGap;
    }
}
