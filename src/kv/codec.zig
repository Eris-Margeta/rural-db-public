//! KV key, value-envelope and leaf codec (design note KV-0 sections 4.1 and 4.2).
//! Pure functions over caller-provided buffers: no allocation, no I/O.
//!
//! - Path from key: lowercase hex, 2-digit segments joined by '/', so a key of K bytes is 3K-1 path bytes.
//! - Value envelope: `u8 format=1 | u64le key_version | payload`.
//! - Leaf (48 bytes, grove_map layout): [0] kind, [1..35] hash, [35..39] mode u32le, [39] flag, [40..48] size u64le.
//!   Value leaf = kind 0, mode 0o100644, flag 0, size = value (payload) length. Delete leaf = kind 2, all else zero.
const std = @import("std");

pub const max_key_bytes: usize = 1024;
pub const max_blob_bytes: u64 = 256 * 1024 * 1024;
pub const envelope_format: u8 = 1;
pub const envelope_header_len: usize = 9;
pub const leaf_len: usize = 48;
pub const Leaf = [leaf_len]u8;
pub const Hash = [34]u8;

pub const PathError = error{ InvalidKey, BufferTooSmall };
pub const DecodePathError = error{ InvalidKey, BufferTooSmall, BadLength, BadSeparator, BadHex };
pub const EnvelopeError = error{ Truncated, BadFormat, BufferTooSmall };
pub const LeafError = error{ BadLeaf, ValueTooLarge };

/// Path length of a key of `key_len` bytes (3K-1; 0 for the refused empty key).
pub fn pathLen(key_len: usize) usize {
    return if (key_len == 0) 0 else 3 * key_len - 1;
}

const hex = "0123456789abcdef";

pub fn encodePath(out: []u8, key: []const u8) PathError![]u8 {
    if (key.len == 0 or key.len > max_key_bytes) return error.InvalidKey;
    const n = pathLen(key.len);
    if (out.len < n) return error.BufferTooSmall;
    for (key, 0..) |b, i| {
        const o = i * 3;
        out[o] = hex[b >> 4];
        out[o + 1] = hex[b & 15];
        if (i + 1 < key.len) out[o + 2] = '/';
    }
    return out[0..n];
}

fn nibble(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        else => null,
    };
}

pub fn decodePath(out: []u8, path: []const u8) DecodePathError![]u8 {
    if (path.len < 2 or path.len % 3 != 2) return error.BadLength;
    const k = (path.len + 1) / 3;
    if (k > max_key_bytes) return error.InvalidKey;
    if (out.len < k) return error.BufferTooSmall;
    for (0..k) |i| {
        const o = i * 3;
        if (i + 1 < k and path[o + 2] != '/') return error.BadSeparator;
        const hi = nibble(path[o]) orelse return error.BadHex;
        const lo = nibble(path[o + 1]) orelse return error.BadHex;
        out[i] = hi << 4 | lo;
    }
    return out[0..k];
}

pub fn encodeEnvelope(out: []u8, key_version: u64, payload: []const u8) EnvelopeError![]u8 {
    const n = envelope_header_len + payload.len;
    if (out.len < n) return error.BufferTooSmall;
    out[0] = envelope_format;
    std.mem.writeInt(u64, out[1..9], key_version, .little);
    @memcpy(out[9..n], payload);
    return out[0..n];
}

pub const Envelope = struct { key_version: u64, payload: []const u8 };

pub fn decodeEnvelope(blob: []const u8) EnvelopeError!Envelope {
    if (blob.len < envelope_header_len) return error.Truncated;
    if (blob[0] != envelope_format) return error.BadFormat;
    return .{ .key_version = std.mem.readInt(u64, blob[1..9], .little), .payload = blob[9..] };
}

const mode_file: u32 = 0o100644;

fn isMultihash(h: []const u8) bool {
    return (h[0] == 0x1e or h[0] == 0x12) and h[1] == 0x20;
}

/// Leaf for a value blob: `hash` is the envelope blob's 34-byte multihash, `value_len` the value length.
pub fn buildLeaf(hash: Hash, value_len: u64) LeafError!Leaf {
    if (!isMultihash(&hash)) return error.BadLeaf;
    if (value_len > max_blob_bytes) return error.ValueTooLarge;
    var l: Leaf = @splat(0);
    l[0] = 0;
    @memcpy(l[1..35], &hash);
    std.mem.writeInt(u32, l[35..39], mode_file, .little);
    std.mem.writeInt(u64, l[40..48], value_len, .little);
    return l;
}

/// Leaf that removes a path (kind 2, mode 0, zero hash).
pub fn absentLeaf() Leaf {
    var l: Leaf = @splat(0);
    l[0] = 2;
    return l;
}

pub const DecodedLeaf = struct { hash: Hash, value_len: u64 };

pub fn decodeLeaf(leaf: Leaf) LeafError!DecodedLeaf {
    if (leaf[0] != 0 or leaf[39] != 0) return error.BadLeaf;
    if (std.mem.readInt(u32, leaf[35..39], .little) != mode_file) return error.BadLeaf;
    if (!isMultihash(leaf[1..35])) return error.BadLeaf;
    return .{ .hash = leaf[1..35].*, .value_len = std.mem.readInt(u64, leaf[40..48], .little) };
}
