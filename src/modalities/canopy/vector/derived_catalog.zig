//! Canopy CV-03: canonical codec of the derived catalogue record `rural.canopy.vector-derived/1`
//! (master spec chapter 21 section 5.3; framing section 5; RF-109, D-R50, D-R57, RF-184).
//! Pure: imports std only; no IO, no allocation, caller buffers.
//!
//! A derived catalogue record is a cache of a computable fact (D-R50): deleting every such record
//! and its blob loses nothing; truth and derived bytes never share a blob (RF-176).
//!
//! Record layout, all integers little-endian (fixed 167 bytes):
//!   u8 len(domain) || domain (29 B) || u8 alg_id (1 = SHA-256)          31 B
//!   truth_digest      33 B  u8 alg_id (1) || 32 B
//!   definition_id     33 B  u8 alg_id (1) || 32 B
//!   u8 component      1 = q8 | 2 = bits | 3 = graph                      1 B
//!   blob_addr         36 B  RF-109 addr slot (non-zero: code != 0, 1 <= len <= 34, zero-padded)
//!   blob_digest       33 B  u8 alg_id (1) || 32 B
//!
//! Decode is strict and canonical: exact length, valid framing, known component code, valid
//! embedded alg_ids and RF-109 address, no trailing byte.
const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const domain = "rural.canopy.vector-derived/1";
comptime {
    if (domain.len != 29) @compileError("rural.canopy.vector-derived/1 is 29 bytes");
}

pub const alg_sha256: u8 = 1;
pub const digest_bytes: usize = 1 + Sha256.digest_length;
pub const addr_bytes: usize = 36;
pub const framing_bytes: usize = 1 + domain.len + 1;
pub const encoded_bytes: usize = framing_bytes + digest_bytes + digest_bytes + 1 + addr_bytes + digest_bytes;

comptime {
    if (digest_bytes != 33) @compileError("digest_bytes must be 33");
    if (framing_bytes != 31) @compileError("framing_bytes must be 31");
    if (encoded_bytes != 167) @compileError("derived catalogue record is 167 bytes");
}

pub const Addr = [addr_bytes]u8;
pub const Digest = [digest_bytes]u8;
pub const DefinitionId = Digest;

pub const Component = enum(u8) {
    q8 = 1,
    bits = 2,
    graph = 3,
};

pub const Record = struct {
    truth_digest: Digest,
    definition_id: DefinitionId,
    component: Component,
    blob_addr: Addr,
    blob_digest: Digest,
};

/// Typed refusals: no partial result is ever returned.
pub const Error = error{
    /// Input shorter than 167 bytes, or caller output buffer too small.
    Truncated,
    /// Bytes after the 167-byte record.
    TrailingByte,
    WrongDomain,
    WrongAlg,
    /// Component byte outside {1 (q8), 2 (bits), 3 (graph)}.
    UnknownCode,
    /// Embedded 33-byte digest (truth_digest, definition_id, or blob_digest) has unknown alg_id.
    BadDigest,
    /// Malformed or all-zero RF-109 36-byte address slot.
    InvalidAddress,
};

pub fn isZeroAddr(addr: Addr) bool {
    for (addr) |b| if (b != 0) return false;
    return true;
}

/// Validates a non-zero RF-109 36-byte address slot: code != 0, 1 <= len <= 34, zero-padded.
pub fn isValidAddr(addr: Addr) bool {
    if (addr[0] == 0) return false;
    const len: usize = addr[1];
    if (len == 0 or len > 34) return false;
    for (addr[2 + len ..]) |b| if (b != 0) return false;
    return true;
}

fn componentFromByte(raw: u8) Error!Component {
    return switch (raw) {
        1 => .q8,
        2 => .bits,
        3 => .graph,
        else => error.UnknownCode,
    };
}

pub fn validate(r: Record) Error!void {
    if (r.truth_digest[0] != alg_sha256) return error.BadDigest;
    if (r.definition_id[0] != alg_sha256) return error.BadDigest;
    _ = try componentFromByte(@intFromEnum(r.component));
    if (!isValidAddr(r.blob_addr)) return error.InvalidAddress;
    if (r.blob_digest[0] != alg_sha256) return error.BadDigest;
}

pub fn encodedLen(r: Record) Error!usize {
    try validate(r);
    return encoded_bytes;
}

/// Write the canonical 167-byte derived catalogue record into `out`; an invalid record or a short
/// buffer is a typed refusal and `out` is untouched.
pub fn encode(r: Record, out: []u8) Error![]u8 {
    const len = try encodedLen(r);
    if (out.len < len) return error.Truncated;
    var at: usize = 0;
    out[at] = @intCast(domain.len);
    at += 1;
    @memcpy(out[at..][0..domain.len], domain);
    at += domain.len;
    out[at] = alg_sha256;
    at += 1;
    @memcpy(out[at..][0..digest_bytes], &r.truth_digest);
    at += digest_bytes;
    @memcpy(out[at..][0..digest_bytes], &r.definition_id);
    at += digest_bytes;
    out[at] = @intFromEnum(r.component);
    at += 1;
    @memcpy(out[at..][0..addr_bytes], &r.blob_addr);
    at += addr_bytes;
    @memcpy(out[at..][0..digest_bytes], &r.blob_digest);
    at += digest_bytes;
    std.debug.assert(at == encoded_bytes);
    return out[0..encoded_bytes];
}

/// Strict canonical decode of exactly one derived catalogue record. Never returns a partial result.
pub fn decode(bytes: []const u8) Error!Record {
    if (bytes.len < 1) return error.Truncated;
    if (bytes[0] != domain.len) return error.WrongDomain;
    if (bytes.len < 1 + domain.len) return error.Truncated;
    if (!std.mem.eql(u8, bytes[1..][0..domain.len], domain)) return error.WrongDomain;
    if (bytes.len < framing_bytes) return error.Truncated;
    if (bytes[framing_bytes - 1] != alg_sha256) return error.WrongAlg;
    if (bytes.len < encoded_bytes) return error.Truncated;
    if (bytes.len > encoded_bytes) return error.TrailingByte;

    var at: usize = framing_bytes;
    const truth_digest: Digest = bytes[at..][0..digest_bytes].*;
    at += digest_bytes;
    const definition_id: DefinitionId = bytes[at..][0..digest_bytes].*;
    at += digest_bytes;
    const component = try componentFromByte(bytes[at]);
    at += 1;
    const blob_addr: Addr = bytes[at..][0..addr_bytes].*;
    at += addr_bytes;
    const blob_digest: Digest = bytes[at..][0..digest_bytes].*;
    at += digest_bytes;
    std.debug.assert(at == encoded_bytes);

    const rec: Record = .{
        .truth_digest = truth_digest,
        .definition_id = definition_id,
        .component = component,
        .blob_addr = blob_addr,
        .blob_digest = blob_digest,
    };
    try validate(rec);
    return rec;
}

pub fn eql(a: Record, b: Record) bool {
    return std.mem.eql(u8, &a.truth_digest, &b.truth_digest) and
        std.mem.eql(u8, &a.definition_id, &b.definition_id) and
        a.component == b.component and
        std.mem.eql(u8, &a.blob_addr, &b.blob_addr) and
        std.mem.eql(u8, &a.blob_digest, &b.blob_digest);
}
