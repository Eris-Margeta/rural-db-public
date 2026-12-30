//! Canopy CV-03: canonical codec of the durable vector manifest `rural.canopy.vector-manifest/1`
//! (master spec chapter 21 section 5.2; framing section 5; semantics sections 7.2, 7.5;
//! RF-109, D-R57, RF-184).
//! Pure: imports std only; no IO, no allocation, caller buffers.
//!
//! Record layout, all integers little-endian:
//!   u8 len(domain) || domain (30 B) || u8 alg_id (1 = SHA-256)          32 B
//!   space_id          33 B  u8 alg_id (1) || 32 B
//!   definition_id     33 B  u8 alg_id (1) || 32 B
//!   le64 generation
//!   le64 sealed_through     (log sequence)
//!   le32 segment_count      (0..2^32-1)
//!   segments                segment_count x 133 B, ascending seq_lo:
//!     truth_addr      36 B  RF-109 addr slot (non-zero: code != 0, 1 <= len <= 34, zero-padded)
//!     truth_digest    33 B  u8 alg_id (1) || 32 B
//!     le64 seq_lo
//!     le64 seq_hi           (>= seq_lo, <= sealed_through)
//!     le32 rows             (>= 1)
//!     le32 tombs
//!     le32 dead_count       (<= rows)
//!     dead_addr       36 B  36 zero bytes iff dead_count == 0; valid non-zero RF-109 addr iff dead_count > 0
//!
//! manifest_id = u8 alg_id (1) || SHA-256(canonical record).
//! Semantics enforced on encode and decode:
//!   - segment seq ranges [seq_lo, seq_hi] are strictly ascending and non-overlapping (seg[i].seq_lo > seg[i-1].seq_hi)
//!   - seq_hi >= seq_lo
//!   - sealed_through >= every seq_hi
//!   - dead_count == 0 iff dead_addr is 36 zero bytes; dead_count <= rows; rows >= 1
//!   - exact length, valid framing, valid embedded alg_ids and RF-109 addresses, no trailing byte
const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const domain = "rural.canopy.vector-manifest/1";
comptime {
    if (domain.len != 30) @compileError("rural.canopy.vector-manifest/1 is 30 bytes");
}

pub const alg_sha256: u8 = 1;
pub const digest_bytes: usize = 1 + Sha256.digest_length;
pub const addr_bytes: usize = 36;
pub const framing_bytes: usize = 1 + domain.len + 1;
pub const header_bytes: usize = framing_bytes + digest_bytes + digest_bytes + 8 + 8 + 4;
pub const segment_entry_bytes: usize = addr_bytes + digest_bytes + 8 + 8 + 4 + 4 + 4 + addr_bytes;

comptime {
    if (digest_bytes != 33) @compileError("digest_bytes must be 33");
    if (framing_bytes != 32) @compileError("framing_bytes must be 32");
    if (header_bytes != 118) @compileError("manifest header is 118 bytes");
    if (segment_entry_bytes != 133) @compileError("manifest segment entry is 133 bytes");
}

pub const Addr = [addr_bytes]u8;
pub const Digest = [digest_bytes]u8;
pub const SpaceId = Digest;
pub const DefinitionId = Digest;
pub const ManifestId = Digest;

pub const zero_addr: Addr = .{0} ** addr_bytes;

pub const SegmentEntry = struct {
    truth_addr: Addr,
    truth_digest: Digest,
    seq_lo: u64,
    seq_hi: u64,
    rows: u32,
    tombs: u32,
    dead_count: u32,
    dead_addr: Addr,
};

pub const Input = struct {
    space_id: SpaceId,
    definition_id: DefinitionId,
    generation: u64,
    sealed_through: u64,
    segments: []const SegmentEntry,
};

/// Typed refusals: no partial result is ever returned.
pub const Error = error{
    /// Input shorter than the record it announces, or caller output buffer too small.
    Truncated,
    /// Bytes after the end of a complete record.
    TrailingByte,
    WrongDomain,
    WrongAlg,
    /// Embedded 33-byte digest (space_id, definition_id, or truth_digest) has unknown alg_id.
    BadDigest,
    /// Malformed RF-109 36-byte address slot (code == 0, len == 0 or > 34, or non-zero padding).
    InvalidAddress,
    /// Segment row count is zero (truth segments require 1..2^32-1 rows).
    InvalidRowCount,
    /// Segment dead_count exceeds rows.
    DeadCountExceedsRows,
    /// dead_count > 0 with an all-zero dead_addr.
    MissingDeadAddr,
    /// dead_count == 0 with a non-zero dead_addr.
    UnexpectedDeadAddr,
    /// Segment has seq_hi < seq_lo.
    InvalidSeqRange,
    /// Segment seq_lo is less than the previous segment's seq_lo.
    UnsortedSegments,
    /// Segment seq_lo overlaps the previous segment's [seq_lo, seq_hi] range.
    OverlappingSeqRange,
    /// Segment seq_hi exceeds manifest sealed_through.
    SeqExceedsSealedThrough,
    /// Count or byte-length overflow outside format bounds.
    NonCanonical,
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

fn validateEntry(s: SegmentEntry, sealed_through: u64, prev: ?SegmentEntry) Error!void {
    if (!isValidAddr(s.truth_addr)) return error.InvalidAddress;
    if (s.truth_digest[0] != alg_sha256) return error.BadDigest;
    if (s.seq_hi < s.seq_lo) return error.InvalidSeqRange;
    if (s.seq_hi > sealed_through) return error.SeqExceedsSealedThrough;
    if (prev) |p| {
        if (s.seq_lo < p.seq_lo) return error.UnsortedSegments;
        if (s.seq_lo <= p.seq_hi) return error.OverlappingSeqRange;
    }
    if (s.rows == 0) return error.InvalidRowCount;
    if (s.dead_count > s.rows) return error.DeadCountExceedsRows;
    if (s.dead_count == 0) {
        if (!isZeroAddr(s.dead_addr)) return error.UnexpectedDeadAddr;
    } else {
        if (isZeroAddr(s.dead_addr)) return error.MissingDeadAddr;
        if (!isValidAddr(s.dead_addr)) return error.InvalidAddress;
    }
}

pub fn validate(input: Input) Error!void {
    if (input.space_id[0] != alg_sha256) return error.BadDigest;
    if (input.definition_id[0] != alg_sha256) return error.BadDigest;
    if (input.segments.len > std.math.maxInt(u32)) return error.NonCanonical;
    var prev: ?SegmentEntry = null;
    for (input.segments) |s| {
        try validateEntry(s, input.sealed_through, prev);
        prev = s;
    }
}

pub fn encodedLen(input: Input) Error!usize {
    try validate(input);
    const seg_bytes = std.math.mul(usize, input.segments.len, segment_entry_bytes) catch return error.NonCanonical;
    return std.math.add(usize, header_bytes, seg_bytes) catch return error.NonCanonical;
}

fn emit(sink: anytype, input: Input) void {
    sink.bytes(&[_]u8{@intCast(domain.len)});
    sink.bytes(domain);
    sink.bytes(&[_]u8{alg_sha256});
    sink.bytes(&input.space_id);
    sink.bytes(&input.definition_id);
    sink.int(u64, input.generation);
    sink.int(u64, input.sealed_through);
    sink.int(u32, @intCast(input.segments.len));
    for (input.segments) |s| {
        sink.bytes(&s.truth_addr);
        sink.bytes(&s.truth_digest);
        sink.int(u64, s.seq_lo);
        sink.int(u64, s.seq_hi);
        sink.int(u32, s.rows);
        sink.int(u32, s.tombs);
        sink.int(u32, s.dead_count);
        sink.bytes(&s.dead_addr);
    }
}

const BufferSink = struct {
    out: []u8,
    at: usize = 0,
    fn bytes(self: *BufferSink, data: []const u8) void {
        @memcpy(self.out[self.at..][0..data.len], data);
        self.at += data.len;
    }
    fn int(self: *BufferSink, comptime T: type, v: T) void {
        std.mem.writeInt(T, self.out[self.at..][0..@sizeOf(T)], v, .little);
        self.at += @sizeOf(T);
    }
};

const HashSink = struct {
    h: Sha256 = Sha256.init(.{}),
    fn bytes(self: *HashSink, data: []const u8) void {
        self.h.update(data);
    }
    fn int(self: *HashSink, comptime T: type, v: T) void {
        var buf: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &buf, v, .little);
        self.h.update(&buf);
    }
};

/// Write the canonical manifest record into `out`; an invalid input or a short buffer is a typed
/// refusal and `out` is untouched.
pub fn encode(input: Input, out: []u8) Error![]u8 {
    const len = try encodedLen(input);
    if (out.len < len) return error.Truncated;
    var sink: BufferSink = .{ .out = out[0..len] };
    emit(&sink, input);
    std.debug.assert(sink.at == len);
    return out[0..len];
}

/// manifest_id = alg_id (1) || SHA-256(canonical record). Pure, zero allocation, streaming.
pub fn manifestId(input: Input) Error!ManifestId {
    try validate(input);
    var sink: HashSink = .{};
    emit(&sink, input);
    var out: ManifestId = undefined;
    out[0] = alg_sha256;
    sink.h.final(out[1..]);
    return out;
}

fn readU32(bytes: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, bytes[off..][0..4], .little);
}

fn readU64(bytes: []const u8, off: usize) u64 {
    return std.mem.readInt(u64, bytes[off..][0..8], .little);
}

fn readSegmentEntry(bytes: []const u8, off: usize) SegmentEntry {
    return .{
        .truth_addr = bytes[off..][0..addr_bytes].*,
        .truth_digest = bytes[off + 36 ..][0..digest_bytes].*,
        .seq_lo = readU64(bytes, off + 69),
        .seq_hi = readU64(bytes, off + 77),
        .rows = readU32(bytes, off + 85),
        .tombs = readU32(bytes, off + 89),
        .dead_count = readU32(bytes, off + 93),
        .dead_addr = bytes[off + 97 ..][0..addr_bytes].*,
    };
}

/// Borrowed view over a strictly decoded `rural.canopy.vector-manifest/1` record.
/// Zero allocation; segment entries are read directly from `bytes`.
pub const Manifest = struct {
    bytes: []const u8,
    space_id: SpaceId,
    definition_id: DefinitionId,
    generation: u64,
    sealed_through: u64,
    segment_count: u32,
    manifest_id: ManifestId,

    pub fn segmentCount(self: Manifest) usize {
        return self.segment_count;
    }

    pub fn segmentAt(self: Manifest, idx: usize) SegmentEntry {
        std.debug.assert(idx < self.segment_count);
        const off = header_bytes + idx * segment_entry_bytes;
        return readSegmentEntry(self.bytes, off);
    }

    pub fn copySegments(self: Manifest, out: []SegmentEntry) Error![]SegmentEntry {
        const n: usize = self.segment_count;
        if (out.len < n) return error.Truncated;
        for (0..n) |i| out[i] = self.segmentAt(i);
        return out[0..n];
    }
};

/// Strict canonical decode of exactly one manifest record. Never returns a partial result.
pub fn decode(bytes: []const u8) Error!Manifest {
    if (bytes.len < 1) return error.Truncated;
    if (bytes[0] != domain.len) return error.WrongDomain;
    if (bytes.len < 1 + domain.len) return error.Truncated;
    if (!std.mem.eql(u8, bytes[1..][0..domain.len], domain)) return error.WrongDomain;
    if (bytes.len < framing_bytes) return error.Truncated;
    if (bytes[framing_bytes - 1] != alg_sha256) return error.WrongAlg;
    if (bytes.len < header_bytes) return error.Truncated;

    const space_id: SpaceId = bytes[framing_bytes..][0..digest_bytes].*;
    const definition_id: DefinitionId = bytes[framing_bytes + digest_bytes ..][0..digest_bytes].*;
    if (space_id[0] != alg_sha256) return error.BadDigest;
    if (definition_id[0] != alg_sha256) return error.BadDigest;

    const gen_off = framing_bytes + 2 * digest_bytes;
    const generation = readU64(bytes, gen_off);
    const sealed_through = readU64(bytes, gen_off + 8);
    const segment_count = readU32(bytes, gen_off + 16);

    const seg_bytes = std.math.mul(usize, segment_count, segment_entry_bytes) catch return error.NonCanonical;
    const total = std.math.add(usize, header_bytes, seg_bytes) catch return error.NonCanonical;
    if (bytes.len < total) return error.Truncated;
    if (bytes.len > total) return error.TrailingByte;

    var prev: ?SegmentEntry = null;
    for (0..segment_count) |i| {
        const entry = readSegmentEntry(bytes, header_bytes + i * segment_entry_bytes);
        try validateEntry(entry, sealed_through, prev);
        prev = entry;
    }

    var id: ManifestId = undefined;
    id[0] = alg_sha256;
    Sha256.hash(bytes, id[1..], .{});

    return .{
        .bytes = bytes,
        .space_id = space_id,
        .definition_id = definition_id,
        .generation = generation,
        .sealed_through = sealed_through,
        .segment_count = segment_count,
        .manifest_id = id,
    };
}

pub fn eqlEntry(a: SegmentEntry, b: SegmentEntry) bool {
    return std.mem.eql(u8, &a.truth_addr, &b.truth_addr) and
        std.mem.eql(u8, &a.truth_digest, &b.truth_digest) and
        a.seq_lo == b.seq_lo and
        a.seq_hi == b.seq_hi and
        a.rows == b.rows and
        a.tombs == b.tombs and
        a.dead_count == b.dead_count and
        std.mem.eql(u8, &a.dead_addr, &b.dead_addr);
}
