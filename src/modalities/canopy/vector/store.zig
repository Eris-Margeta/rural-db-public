//! Canopy CV-07: one vector store per space over the two ports of ports.zig (master spec chapter 21
//! sections 5.1, 5.2, 5.7, 5.8, 7.1-7.6, 7.8, 8 item 4; chapter 05 sections 1-2; RF-184; D-R68,
//! RF-196). Also the codecs of the two formats added here: the tail record
//! `rural.canopy.vector-tail/1` (section 5.8) and the dead bitmap `rural.canopy.vector-dead/1`
//! (section 5.7).
//!
//! Durability protocol (the order is the whole point; a wrong order loses an acknowledged row):
//!   put   validate -> classify every entry against the current one of its id (new, repeat, stale)
//!         -> refuse the whole put on any stale entry -> encode the new entries as tail records ->
//!         reserve all memory -> PublishPort.publish (one publication, one seq; the first put of a
//!         space also carries the generation-0 manifest, so a space with an acknowledged row always
//!         has exactly one current manifest) -> apply in memory (infallible). Acknowledged only when
//!         publish returned.
//!   seal  take the shortest run of whole tail publications above `sealed_through` that reaches
//!         `tail_seal_rows` (tail entries) or `tail_seal_bytes` (encoded tail record bytes), extended
//!         by whole publications until it keeps at least one row (a truth segment has >= 1 row,
//!         section 5.1) -> keep per id the run's last entry -> sort (partition, id) -> encode the
//!         truth segment -> BlobPort.put (durable) -> dead bitmaps of older segments whose rows the
//!         run supersedes -> BlobPort.put each (durable) -> PublishPort.publish of the manifest with
//!         generation + 1 and sealed_through = the run's last seq -> apply in memory. The run is a
//!         function of the log and the limits only, so a seal retried after a crash yields the same
//!         bytes and the same addresses and adopts any blob the crashed attempt left.
//!         Nothing is ever deleted or rewritten (principle 15).
//!   open  PublishPort.replay -> the current manifest: decode strictly, fetch and strictly decode
//!         every truth segment (part roots are recomputed by truth_segment.decode) and dead bitmap,
//!         recompute every dead bitmap and refuse a mismatch -> replay the tail publications above
//!         `sealed_through` in seq order. No vector-specific repair (section 7.6).
//!
//! Latest-revision resolution: per id the current entry is the last one in (segments ascending
//! seq_lo, then tail publications ascending seq); a later entry always has a strictly higher
//! caller revision (section 5.8), which put enforces and open verifies.
//!
//! Zero cost (section 8 item 4): opening a store over an empty publication log allocates nothing
//! and touches no blob; the store starts no thread. The store is serial: one caller at a time.
//!
//! Derived q8 tables (derived_builder.zig; sections 5.3, 7.3, 7.6; CV-14, the q8 part). Only after
//! `attachDerived`, and only when the definition asks for q8:
//!   attach  read the catalogue; a table that is missing, damaged or of another truth digest is
//!           counted in `derived_stats` and its segment waits for a build. Never an error.
//!   build   `takeDerivedJob` (store call, no I/O) -> `DerivedJob.run` (all the work; touches no store
//!           state, any thread) -> `adoptDerived` (store call, no I/O). `put` and `sealIfDue` never
//!           build, wait for a job or see its failure; they may run while a job runs.
//!   pin     a pinned segment carries its table or null. No answer depends on which (section 16.4).
//! The truth log and the manifest are the same bytes with and without tables.
//!
//! Tail record `rural.canopy.vector-tail/1` (a record, no trailing digest), little-endian:
//!   u8 len(domain) (26) || domain || u8 alg_id (1)               28 B
//!   space_id[33] || u8 kind (1 row, 2 tombstone) || le64 revision (>= 1) || le16 id_len (1..160) || id
//!   kind 1 only: le32 partition || le32 dims (1..65536) || dims x le32 f32 bit patterns (finite)
//! Dead bitmap `rural.canopy.vector-dead/1` (a truth blob), little-endian:
//!   u8 len(domain) (26) || domain || u8 alg_id (1)               28 B
//!   truth_digest[33] || le32 rows (>= 1) || le32 dead_count (>= 1) || ceil(rows/64) x le64 words
//!   digest[33] = alg_id (1) || SHA-256(all preceding bytes)
//!   bit (i mod 64) of word (i / 64) is row i; padding bits zero; popcount == dead_count.
const std = @import("std");
const ports = @import("ports.zig");
const ts = @import("truth_segment.zig");
const mf = @import("manifest.zig");
const d2 = @import("definition2.zig");
pub const derived = @import("derived_builder.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;
const Allocator = std.mem.Allocator;

pub const alg_sha256: u8 = 1;
pub const digest_bytes: usize = 1 + Sha256.digest_length;
pub const max_id_bytes: usize = ts.max_id_bytes;
pub const max_dims: u32 = ts.max_dims;

pub const SpaceId = ts.SpaceId;
pub const Digest = [digest_bytes]u8;
pub const Addr = ports.Addr;
pub const Kind = enum(u8) { row = 1, tombstone = 2 };

comptime {
    if (digest_bytes != 33 or max_id_bytes != 160) @compileError("33-byte digests, 160-byte ids");
    if (alg_sha256 != ts.alg_sha256 or alg_sha256 != mf.alg_sha256 or alg_sha256 != d2.alg_sha256) @compileError("alg_sha256 mismatch");
}

fn validId(id: []const u8) bool {
    return id.len >= 1 and id.len <= max_id_bytes and std.unicode.utf8ValidateSlice(id);
}

fn isFiniteBits(bits: u32) bool {
    return (bits & 0x7f80_0000) != 0x7f80_0000;
}

fn readU16(bytes: []const u8, off: usize) u16 {
    return std.mem.readInt(u16, bytes[off..][0..2], .little);
}
fn readU32(bytes: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, bytes[off..][0..4], .little);
}
fn readU64(bytes: []const u8, off: usize) u64 {
    return std.mem.readInt(u64, bytes[off..][0..8], .little);
}

// ---- tail record codec (section 5.8) ------------------------------------------------------------

pub const tail = struct {
    pub const domain = "rural.canopy.vector-tail/1";
    pub const alg_sha256: u8 = 1;
    pub const framing_bytes: usize = 1 + domain.len + 1;
    /// Through id_len: framing, space_id, kind, revision, id_len.
    pub const fixed_bytes: usize = framing_bytes + digest_bytes + 1 + 8 + 2;
    comptime {
        if (domain.len != 26 or framing_bytes != 28 or fixed_bytes != 72) @compileError("tail record layout");
    }

    pub const TailError = error{
        /// Input shorter than the record it announces, or output buffer too small.
        Truncated,
        TrailingByte,
        WrongDomain,
        WrongAlg,
        /// kind not 1 (row) or 2 (tombstone).
        UnknownCode,
        InvalidRevision,
        InvalidId,
        InvalidDims,
        NonFinite,
    };

    /// Encoder input; `partition` and `vector` are used for rows only.
    pub const Record = struct {
        space_id: SpaceId,
        kind: Kind,
        revision: u64,
        id: []const u8,
        partition: u32 = 0,
        vector: []const f32 = &.{},
    };

    /// Borrowed view over a strictly decoded record.
    pub const View = struct {
        space_id: SpaceId,
        kind: Kind,
        revision: u64,
        id: []const u8,
        partition: u32,
        dims: u32,
        /// dims x le32 bit patterns (empty for a tombstone).
        vector_bytes: []const u8,

        pub fn coordBits(self: View, i: usize) u32 {
            return readU32(self.vector_bytes, 4 * i);
        }
        pub fn readVector(self: View, out: []f32) []f32 {
            std.debug.assert(out.len >= self.dims);
            for (0..self.dims) |i| out[i] = @bitCast(self.coordBits(i));
            return out[0..self.dims];
        }
    };

    fn validate(r: Record) TailError!void {
        if (r.space_id[0] != tail.alg_sha256) return error.WrongAlg;
        if (r.revision == 0) return error.InvalidRevision;
        if (!validId(r.id)) return error.InvalidId;
        if (r.kind == .row) {
            if (r.vector.len == 0 or r.vector.len > max_dims) return error.InvalidDims;
            for (r.vector) |v| if (!isFiniteBits(@bitCast(v))) return error.NonFinite;
        } else if (r.vector.len != 0 or r.partition != 0) return error.InvalidDims;
    }

    pub fn encodedLen(r: Record) TailError!usize {
        try validate(r);
        const body: usize = if (r.kind == .row) 8 + 4 * r.vector.len else 0;
        return fixed_bytes + r.id.len + body;
    }

    /// Canonical record into `out`; an invalid input or a short buffer is a typed refusal.
    pub fn encode(r: Record, out: []u8) TailError![]u8 {
        const len = try encodedLen(r);
        if (out.len < len) return error.Truncated;
        const o = out[0..len];
        o[0] = domain.len;
        @memcpy(o[1..][0..domain.len], domain);
        o[1 + domain.len] = tail.alg_sha256;
        var at: usize = framing_bytes;
        @memcpy(o[at..][0..digest_bytes], &r.space_id);
        at += digest_bytes;
        o[at] = @intFromEnum(r.kind);
        at += 1;
        std.mem.writeInt(u64, o[at..][0..8], r.revision, .little);
        at += 8;
        std.mem.writeInt(u16, o[at..][0..2], @intCast(r.id.len), .little);
        at += 2;
        @memcpy(o[at..][0..r.id.len], r.id);
        at += r.id.len;
        if (r.kind == .row) {
            std.mem.writeInt(u32, o[at..][0..4], r.partition, .little);
            std.mem.writeInt(u32, o[at + 4 ..][0..4], @intCast(r.vector.len), .little);
            at += 8;
            for (r.vector) |v| {
                std.mem.writeInt(u32, o[at..][0..4], @bitCast(v), .little);
                at += 4;
            }
        }
        std.debug.assert(at == len);
        return o;
    }

    /// Strict decode of exactly one record: framing, known kind, revision >= 1, valid id, dims in
    /// range, finite values, exact length. Never a partial result.
    pub fn decode(bytes: []const u8) TailError!View {
        if (bytes.len < 1) return error.Truncated;
        if (bytes[0] != domain.len) return error.WrongDomain;
        if (bytes.len < 1 + domain.len) return error.Truncated;
        if (!std.mem.eql(u8, bytes[1..][0..domain.len], domain)) return error.WrongDomain;
        if (bytes.len < framing_bytes) return error.Truncated;
        if (bytes[framing_bytes - 1] != tail.alg_sha256) return error.WrongAlg;
        if (bytes.len < fixed_bytes) return error.Truncated;
        const space_id: SpaceId = bytes[framing_bytes..][0..digest_bytes].*;
        if (space_id[0] != tail.alg_sha256) return error.WrongAlg;
        var at: usize = framing_bytes + digest_bytes;
        const kind: Kind = switch (bytes[at]) {
            1 => .row,
            2 => .tombstone,
            else => return error.UnknownCode,
        };
        const revision = readU64(bytes, at + 1);
        if (revision == 0) return error.InvalidRevision;
        const id_len: usize = readU16(bytes, at + 9);
        at += 11;
        if (id_len == 0 or id_len > max_id_bytes) return error.InvalidId;
        if (bytes.len < at + id_len) return error.Truncated;
        const id = bytes[at..][0..id_len];
        if (!std.unicode.utf8ValidateSlice(id)) return error.InvalidId;
        at += id_len;
        var view: View = .{ .space_id = space_id, .kind = kind, .revision = revision, .id = id, .partition = 0, .dims = 0, .vector_bytes = bytes[at..at] };
        if (kind == .row) {
            if (bytes.len < at + 8) return error.Truncated;
            view.partition = readU32(bytes, at);
            const dims = readU32(bytes, at + 4);
            at += 8;
            if (dims == 0 or dims > max_dims) return error.InvalidDims;
            const vlen: usize = 4 * @as(usize, dims);
            if (bytes.len < at + vlen) return error.Truncated;
            view.dims = dims;
            view.vector_bytes = bytes[at..][0..vlen];
            at += vlen;
            for (0..dims) |i| if (!isFiniteBits(view.coordBits(i))) return error.NonFinite;
        }
        if (bytes.len > at) return error.TrailingByte;
        return view;
    }
};

// ---- dead bitmap codec (section 5.7) ------------------------------------------------------------

pub const dead = struct {
    pub const domain = "rural.canopy.vector-dead/1";
    pub const alg_sha256: u8 = 1;
    pub const framing_bytes: usize = 1 + domain.len + 1;
    pub const header_bytes: usize = framing_bytes + digest_bytes + 4 + 4;
    comptime {
        if (domain.len != 26 or framing_bytes != 28 or header_bytes != 69) @compileError("dead bitmap layout");
    }

    pub const DeadError = error{
        /// Input shorter than the blob it announces, or output buffer too small.
        Truncated,
        TrailingByte,
        WrongDomain,
        WrongAlg,
        /// rows == 0.
        EmptyBitmap,
        /// dead_count == 0 (a segment without dead rows has no bitmap).
        NoDeadRow,
        /// A set bit at or above `rows`.
        NonZeroPadding,
        /// popcount != dead_count, or the word slice has the wrong length.
        CountMismatch,
        /// Trailing digest does not match SHA-256 of the preceding bytes.
        BadDigest,
        /// Truth digest, rows or dead_count differ from the manifest entry.
        ManifestMismatch,
    };

    pub fn wordCount(rows: u32) usize {
        return (@as(usize, rows) + 63) / 64;
    }

    pub fn encodedLen(rows: u32) usize {
        return header_bytes + 8 * wordCount(rows) + digest_bytes;
    }

    /// Popcount of `words` after checking rows >= 1, the word count and zero padding.
    pub fn countDead(rows: u32, words: []const u64) DeadError!u32 {
        if (rows == 0) return error.EmptyBitmap;
        if (words.len != wordCount(rows)) return error.CountMismatch;
        const tail_bits: u6 = @intCast(rows % 64);
        if (tail_bits != 0 and (words[words.len - 1] >> tail_bits) != 0) return error.NonZeroPadding;
        var n: u64 = 0;
        for (words) |w| n += @popCount(w);
        if (n == 0) return error.NoDeadRow;
        return @intCast(n);
    }

    pub fn encode(truth_digest: Digest, rows: u32, words: []const u64, out: []u8) DeadError![]u8 {
        if (truth_digest[0] != dead.alg_sha256) return error.WrongAlg;
        const count = try countDead(rows, words);
        const len = encodedLen(rows);
        if (out.len < len) return error.Truncated;
        const o = out[0..len];
        o[0] = domain.len;
        @memcpy(o[1..][0..domain.len], domain);
        o[1 + domain.len] = dead.alg_sha256;
        @memcpy(o[framing_bytes..][0..digest_bytes], &truth_digest);
        std.mem.writeInt(u32, o[framing_bytes + digest_bytes ..][0..4], rows, .little);
        std.mem.writeInt(u32, o[framing_bytes + digest_bytes + 4 ..][0..4], count, .little);
        for (words, 0..) |w, i| std.mem.writeInt(u64, o[header_bytes + 8 * i ..][0..8], w, .little);
        const body = len - digest_bytes;
        o[body] = dead.alg_sha256;
        Sha256.hash(o[0..body], o[body + 1 ..][0..Sha256.digest_length], .{});
        return o;
    }

    pub const View = struct {
        truth_digest: Digest,
        rows: u32,
        dead_count: u32,
        words_bytes: []const u8,

        pub fn word(self: View, i: usize) u64 {
            return readU64(self.words_bytes, 8 * i);
        }
        pub fn isDead(self: View, row: u32) bool {
            std.debug.assert(row < self.rows);
            return (self.word(row / 64) >> @intCast(row % 64)) & 1 == 1;
        }
        pub fn copyWords(self: View, out: []u64) []u64 {
            const n = wordCount(self.rows);
            std.debug.assert(out.len >= n);
            for (0..n) |i| out[i] = self.word(i);
            return out[0..n];
        }
    };

    /// Strict decode: framing, embedded alg, rows >= 1, exact length, trailing digest, zero
    /// padding, popcount == dead_count >= 1.
    pub fn decode(bytes: []const u8) DeadError!View {
        if (bytes.len < 1) return error.Truncated;
        if (bytes[0] != domain.len) return error.WrongDomain;
        if (bytes.len < 1 + domain.len) return error.Truncated;
        if (!std.mem.eql(u8, bytes[1..][0..domain.len], domain)) return error.WrongDomain;
        if (bytes.len < framing_bytes) return error.Truncated;
        if (bytes[framing_bytes - 1] != dead.alg_sha256) return error.WrongAlg;
        if (bytes.len < header_bytes) return error.Truncated;
        const truth_digest: Digest = bytes[framing_bytes..][0..digest_bytes].*;
        if (truth_digest[0] != dead.alg_sha256) return error.WrongAlg;
        const rows = readU32(bytes, framing_bytes + digest_bytes);
        const count = readU32(bytes, framing_bytes + digest_bytes + 4);
        if (rows == 0) return error.EmptyBitmap;
        if (count == 0) return error.NoDeadRow;
        const len = encodedLen(rows);
        if (bytes.len < len) return error.Truncated;
        if (bytes.len > len) return error.TrailingByte;
        const body = len - digest_bytes;
        if (bytes[body] != dead.alg_sha256) return error.WrongAlg;
        var h: [Sha256.digest_length]u8 = undefined;
        Sha256.hash(bytes[0..body], &h, .{});
        if (!std.mem.eql(u8, &h, bytes[body + 1 ..][0..Sha256.digest_length])) return error.BadDigest;
        const view: View = .{ .truth_digest = truth_digest, .rows = rows, .dead_count = count, .words_bytes = bytes[header_bytes..body] };
        const n = wordCount(rows);
        const tail_bits: u6 = @intCast(rows % 64);
        if (tail_bits != 0 and (view.word(n - 1) >> tail_bits) != 0) return error.NonZeroPadding;
        var pop: u64 = 0;
        for (0..n) |i| pop += @popCount(view.word(i));
        if (pop != count) return error.CountMismatch;
        return view;
    }

    /// `decode` plus the manifest cross-check of section 5.7: same truth digest, rows and
    /// dead_count as the manifest's segment entry.
    pub fn decodeFor(bytes: []const u8, entry: mf.SegmentEntry) DeadError!View {
        const v = try decode(bytes);
        if (!std.mem.eql(u8, &v.truth_digest, &entry.truth_digest) or v.rows != entry.rows or v.dead_count != entry.dead_count) return error.ManifestMismatch;
        return v;
    }
};

// ---- store --------------------------------------------------------------------------------------

/// Caller-given seal limits (section 7.2). A seal is due when the tail holds at least
/// `tail_seal_rows` entries (rows and tombstones) or `tail_seal_bytes` encoded tail record bytes.
pub const Limits = struct {
    tail_seal_rows: u32,
    tail_seal_bytes: u64,
};

/// The space this store holds: its id, its dimension (from the space descriptor,
/// src/query/vector_space.zig:52) and its `/2` definition (definition2.zig:82).
pub const Space = struct {
    space_id: SpaceId,
    dims: u32,
    definition: d2.Definition,
};

pub const StoreError = error{
    OutOfMemory,
    /// Invalid store configuration (dims, limits, definition, or a definition of another space).
    InvalidConfig,
    /// A put with no entry.
    EmptyPut,
    InvalidId,
    InvalidRevision,
    DimensionMismatch,
    NonFinite,
    /// The same id twice in one put.
    DuplicateId,
    /// An entry that is neither a strictly higher revision nor an exact repeat of the current one.
    StaleRevision,
    /// The committed manifest or a tail record names another space.
    SpaceMismatch,
    /// The committed manifest names another definition.
    DefinitionMismatch,
    /// `authorised` partitions not strictly ascending.
    UnsortedPartitions,
    /// Committed state that violates a format or protocol rule (strict decode, digests, dead
    /// bitmaps, seq order, revision order); also returned after a port broke its contract.
    Corrupt,
};
pub const Error = StoreError || ports.BlobError || ports.PublishError;

pub const RowPut = struct { id: []const u8, revision: u64, partition: u32, vector: []const f32 };
pub const TombstonePut = struct { id: []const u8, revision: u64 };
pub const Put = union(Kind) { row: RowPut, tombstone: TombstonePut };

pub const PutResult = struct {
    /// The publication's seq, or null when every entry repeated its current entry.
    seq: ?u64,
    appended: u32,
    repeated: u32,
};

pub const SealResult = struct {
    generation: u64,
    sealed_through: u64,
    seq_lo: u64,
    truth_addr: Addr,
    truth_digest: Digest,
    rows: u32,
    tombs: u32,
    /// Older segments whose dead bitmap changed.
    dead_updates: u32,
};

/// Search snapshot: manifest generation and the tail boundary (section 7.5).
pub const Snapshot = struct {
    generation: u64,
    /// Null before the first put of the space (no manifest yet).
    manifest_id: ?mf.ManifestId,
    /// Highest committed tail seq visible to the snapshot (sealed_through when the tail is empty).
    tail_through: u64,
};

/// Latest-revision answer for one id.
pub const Resolved = struct { kind: Kind, revision: u64, partition: u32 };

/// One sealed segment as a search reads it.
pub const SegmentInput = struct {
    segment: ts.Segment,
    entry: mf.SegmentEntry,
    /// ceil(rows/64) words, bit i = row i is not current in the snapshot (the published dead bitmap
    /// plus rows superseded by a tail entry).
    dead: []const u64,
    /// Part directory entries of the authorised partitions, ascending.
    parts: []const ts.PartEntry,
    /// The decoded C-Q8 table of this segment, or null (none built, or none usable). A hint only.
    q8: ?derived.q8.Blob = null,
};

/// One current tail row of an authorised partition.
pub const TailRow = struct { id: []const u8, revision: u64, partition: u32, vector: []const f32 };

/// The inputs of an exact search pinned at one snapshot. Owns its copies and holds a reference on
/// every segment it names, so it stays valid after later puts and seals; `release` once.
pub const Pinned = struct {
    snapshot: Snapshot,
    segments: []const SegmentInput = &.{},
    tail: []const TailRow = &.{},
    held: []const *Loaded = &.{},
    arena: ?std.heap.ArenaAllocator = null,

    pub fn release(self: *Pinned) void {
        for (self.held) |l| l.unref();
        if (self.arena) |*a| a.deinit();
        self.* = .{ .snapshot = self.snapshot };
    }
};

const SegRow = struct { seg: u32, row: u32 };

const TailEntry = struct {
    seq: u64,
    kind: Kind,
    revision: u64,
    partition: u32,
    id: []const u8,
    vector: []const f32,
};

const Pub = struct {
    seq: u64,
    arena: std.heap.ArenaAllocator,
    entries: []TailEntry,
    bytes: u64,
};

const Loc = union(enum) {
    seg_row: SegRow,
    seg_tomb: u32,
    tail: *const TailEntry,
};

const Current = struct {
    kind: Kind,
    revision: u64,
    partition: u32,
    loc: Loc,
    /// The id's row in the newest segment that holds it as a row (the bit a later seal marks dead).
    seg_row: ?SegRow,
};

const DeriveState = enum {
    /// No usable table; a job may be taken.
    pending,
    /// A job holds this segment.
    taken,
    /// `table` is set.
    ready,
    /// This segment has no table under this metric; never tried again.
    refused,
    /// The last build failed; tried again after the next seal, `retryDerived` or open.
    failed,
};

/// Counters of the derived q8 tables since `attachDerived`.
pub const DerivedStats = struct {
    /// Tables found through the catalogue and accepted.
    restored: u64 = 0,
    /// The catalogue could not be read to its end.
    catalog_failed: u64 = 0,
    /// Catalogue records not used: undecodable, of another definition, or naming no segment here.
    records_ignored: u64 = 0,
    /// Catalogued tables not used, by reason (derived_builder.zig LoadError).
    missing: u64 = 0,
    damaged: u64 = 0,
    foreign: u64 = 0,
    unreadable: u64 = 0,
    /// Finished jobs by outcome (derived_builder.zig Outcome).
    built: u64 = 0,
    built_memory_only: u64 = 0,
    refused: u64 = 0,
    failed: u64 = 0,
};

/// One q8 build. `run` may be called on another thread while the store serves puts, seals and pins;
/// taking, adopting and abandoning are store calls (serial). The job keeps its segment alive, also
/// past the store's `deinit`. The store's allocator must allow use from the thread that runs it.
pub const DerivedJob = struct {
    held: *Loaded,
    config: derived.Config,
    definition_id: d2.DefinitionId,
    segment: ts.Segment,
    known: ?derived.catalog.Record,
    outcome: ?derived.Outcome = null,

    pub fn run(self: *DerivedJob) void {
        std.debug.assert(self.outcome == null);
        self.outcome = derived.run(self.held.allocator, self.config, self.definition_id, self.segment, self.known);
    }

    /// Give the job up; its segment waits for another one. Not after `adoptDerived`.
    pub fn abandon(self: *DerivedJob) void {
        if (self.outcome) |o| switch (o) {
            .stored => |x| x.table.deinit(self.held.allocator),
            .memory_only => |x| x.deinit(self.held.allocator),
            .refused, .failed => {},
        };
        self.held.derive = .pending;
        self.held.unref();
        self.* = undefined;
    }
};

/// A loaded truth segment; reference-counted so that a Pinned snapshot can outlive the store.
pub const Loaded = struct {
    allocator: Allocator,
    refs: u32,
    bytes: []u8,
    segment: ts.Segment,
    entry: mf.SegmentEntry,
    /// The published dead bitmap words (all zero when entry.dead_count == 0).
    persisted: []u64,
    /// persisted | rows superseded by a tail entry.
    live_dead: []u64,
    /// Set once and then kept until this segment is freed (pinned snapshots borrow it).
    table: ?derived.Table = null,
    derive: DeriveState = .pending,
    /// The committed catalogue record of this segment's q8 table, usable or not.
    known: ?derived.catalog.Record = null,

    fn create(allocator: Allocator, bytes: []u8, segment: ts.Segment, entry: mf.SegmentEntry) Allocator.Error!*Loaded {
        const l = try allocator.create(Loaded);
        errdefer allocator.destroy(l);
        const n = dead.wordCount(segment.row_count);
        const persisted = try allocator.alloc(u64, n);
        errdefer allocator.free(persisted);
        const live = try allocator.alloc(u64, n);
        @memset(persisted, 0);
        @memset(live, 0);
        l.* = .{ .allocator = allocator, .refs = 1, .bytes = bytes, .segment = segment, .entry = entry, .persisted = persisted, .live_dead = live };
        return l;
    }

    fn unref(self: *Loaded) void {
        self.refs -= 1;
        if (self.refs != 0) return;
        const a = self.allocator;
        if (self.table) |x| x.deinit(a);
        a.free(self.bytes);
        a.free(self.persisted);
        a.free(self.live_dead);
        a.destroy(self);
    }
};

fn setBit(words: []u64, i: u32) void {
    words[i / 64] |= @as(u64, 1) << @intCast(i % 64);
}

fn floatsAsBits(v: []const f32, i: usize) u32 {
    return @bitCast(v[i]);
}

/// Narrow an error from a port replay (anyerror) back into the store's error set.
fn narrow(err: anyerror) Error {
    inline for (@typeInfo(Error).error_set.?) |e| {
        if (err == @field(Error, e.name)) return @field(Error, e.name);
    }
    return error.InputOutput;
}

pub const Store = struct {
    allocator: Allocator,
    space_id: SpaceId,
    dims: u32,
    definition_id: d2.DefinitionId,
    limits: Limits,
    blob: ports.BlobPort,
    publisher: ports.PublishPort,

    has_manifest: bool = false,
    generation: u64 = 0,
    sealed_through: u64 = 0,
    manifest_id: mf.ManifestId = .{0} ** digest_bytes,
    /// Highest seq this store has seen (replayed or returned by publish).
    last_seq: u64 = 0,
    /// Set when a port broke its contract after a commit; every later call refuses with Corrupt.
    broken: bool = false,
    segments: std.ArrayList(*Loaded) = .empty,
    pubs: std.ArrayList(*Pub) = .empty,
    index: std.StringHashMapUnmanaged(Current) = .empty,
    tail_entries: u64 = 0,
    tail_bytes: u64 = 0,
    /// The definition asks for q8 tables.
    wants_q8: bool = false,
    derived_config: ?derived.Config = null,
    derived_stats: DerivedStats = .{},

    /// Open the store of `space` over the two ports and recover its committed state. An empty
    /// publication log allocates nothing and reads no blob.
    pub fn open(allocator: Allocator, space: Space, limits: Limits, blob: ports.BlobPort, publisher: ports.PublishPort) Error!Store {
        if (space.dims == 0 or space.dims > max_dims) return error.InvalidConfig;
        if (space.space_id[0] != alg_sha256) return error.InvalidConfig;
        if (limits.tail_seal_rows == 0 or limits.tail_seal_bytes == 0) return error.InvalidConfig;
        if (!std.mem.eql(u8, &space.definition.space_id, &space.space_id)) return error.InvalidConfig;
        const def_id = d2.definitionId(space.definition) catch return error.InvalidConfig;
        var self: Store = .{ .allocator = allocator, .space_id = space.space_id, .dims = space.dims, .definition_id = def_id, .limits = limits, .blob = blob, .publisher = publisher, .wants_q8 = space.definition.q8 };
        errdefer self.deinit();
        var replayer: Replayer = .{ .store = &self };
        publisher.replay(.{ .ctx = &replayer, .manifest = Replayer.onManifest, .publication = Replayer.onPublication }) catch |err| return narrow(err);
        return self;
    }

    pub fn deinit(self: *Store) void {
        for (self.pubs.items) |p| self.freePub(p);
        self.pubs.deinit(self.allocator);
        for (self.segments.items) |l| l.unref();
        self.segments.deinit(self.allocator);
        self.index.deinit(self.allocator);
        self.* = undefined;
    }

    const Replayer = struct {
        store: *Store,
        seen_manifest: bool = false,

        fn onManifest(ctx: *anyopaque, bytes: []const u8) anyerror!void {
            const r: *Replayer = @ptrCast(@alignCast(ctx));
            if (r.seen_manifest or r.store.pubs.items.len != 0) return error.Corrupt;
            r.seen_manifest = true;
            try r.store.loadManifest(bytes);
        }
        fn onPublication(ctx: *anyopaque, seq: u64, records: []const []const u8) anyerror!void {
            const r: *Replayer = @ptrCast(@alignCast(ctx));
            try r.store.replayPublication(seq, records);
        }
    };

    // ---- derived q8 tables (section 7.3) ---------------------------------------------------------

    /// Switch the q8 tables of this store on and take back those the catalogue names. Once per open.
    /// Whatever is wrong with the catalogue or a table is counted, never returned. Does nothing when
    /// the definition has q8 off; reads nothing when no segment is sealed.
    pub fn attachDerived(self: *Store, config: derived.Config) error{InvalidConfig}!void {
        if (config.threads == 0 or self.derived_config != null) return error.InvalidConfig;
        if (!self.wants_q8) return;
        self.derived_config = config;
        if (self.segments.items.len == 0) return;
        config.catalog.replay(.{ .ctx = self, .record = onCatalogRecord }) catch {
            self.derived_stats.catalog_failed += 1;
        };
        for (self.segments.items) |l| {
            const record = l.known orelse continue;
            l.table = derived.load(self.allocator, config.blob, record, l.segment, config.metric) catch |err| {
                switch (err) {
                    error.Missing => self.derived_stats.missing += 1,
                    error.Damaged => self.derived_stats.damaged += 1,
                    error.Foreign => self.derived_stats.foreign += 1,
                    error.Unreadable => self.derived_stats.unreadable += 1,
                }
                continue;
            };
            l.derive = .ready;
            self.derived_stats.restored += 1;
        }
    }

    fn onCatalogRecord(ctx: *anyopaque, bytes: []const u8) anyerror!void {
        const self: *Store = @ptrCast(@alignCast(ctx));
        const record = derived.catalog.decode(bytes) catch {
            self.derived_stats.records_ignored += 1;
            return;
        };
        // Bits and graph records belong to later slices: not ours, not wrong.
        if (record.component != .q8) return;
        if (std.mem.eql(u8, &record.definition_id, &self.definition_id)) {
            for (self.segments.items) |l| if (std.mem.eql(u8, &l.entry.truth_digest, &record.truth_digest)) {
                l.known = record;
                return;
            };
        }
        self.derived_stats.records_ignored += 1;
    }

    /// The build of the oldest segment that waits for a table, or null. No I/O, no allocation. Every
    /// job ends in `adoptDerived` or `DerivedJob.abandon`.
    pub fn takeDerivedJob(self: *Store) ?DerivedJob {
        const config = self.derived_config orelse return null;
        for (self.segments.items) |l| {
            if (l.derive != .pending) continue;
            l.derive = .taken;
            l.refs += 1;
            return .{ .held = l, .config = config, .definition_id = self.definition_id, .segment = l.segment, .known = l.known };
        }
        return null;
    }

    /// Take over a job that has run; later pins carry its table. No I/O, no allocation.
    pub fn adoptDerived(self: *Store, job: *DerivedJob) void {
        const l = job.held;
        switch (job.outcome.?) {
            .stored => |x| {
                l.table = x.table;
                l.known = x.record;
                l.derive = .ready;
                self.derived_stats.built += 1;
            },
            .memory_only => |x| {
                l.table = x;
                l.derive = .ready;
                self.derived_stats.built_memory_only += 1;
            },
            .refused => {
                l.derive = .refused;
                self.derived_stats.refused += 1;
            },
            .failed => {
                l.derive = .failed;
                self.derived_stats.failed += 1;
            },
        }
        l.unref();
        job.* = undefined;
    }

    /// Let segments whose last build failed be built again.
    pub fn retryDerived(self: *Store) void {
        for (self.segments.items) |l| if (l.derive == .failed) {
            l.derive = .pending;
        };
    }

    // ---- read side ------------------------------------------------------------------------------

    pub fn snapshot(self: *const Store) Snapshot {
        const tail_through = if (self.pubs.items.len == 0) self.sealed_through else self.pubs.items[self.pubs.items.len - 1].seq;
        return .{ .generation = self.generation, .manifest_id = if (self.has_manifest) self.manifest_id else null, .tail_through = tail_through };
    }

    pub fn segmentCount(self: *const Store) usize {
        return self.segments.items.len;
    }
    pub fn segmentEntry(self: *const Store, i: usize) mf.SegmentEntry {
        return self.segments.items[i].entry;
    }
    pub fn segmentView(self: *const Store, i: usize) ts.Segment {
        return self.segments.items[i].segment;
    }
    /// The published dead bitmap words of segment `i` (all zero when it has none).
    pub fn persistedDead(self: *const Store, i: usize) []const u64 {
        return self.segments.items[i].persisted;
    }
    pub fn tailPublications(self: *const Store) usize {
        return self.pubs.items.len;
    }
    pub fn tailEntries(self: *const Store) u64 {
        return self.tail_entries;
    }
    pub fn tailBytes(self: *const Store) u64 {
        return self.tail_bytes;
    }
    pub fn sealDue(self: *const Store) bool {
        return self.tail_entries >= self.limits.tail_seal_rows or self.tail_bytes >= self.limits.tail_seal_bytes;
    }

    /// The current entry of `id`; when it is a row and `out` is given (len >= dims), its vector is
    /// copied into `out`.
    pub fn lookup(self: *const Store, id: []const u8, out: ?[]f32) ?Resolved {
        const cur = self.index.get(id) orelse return null;
        if (out) |o| {
            if (cur.kind == .row) {
                std.debug.assert(o.len >= self.dims);
                switch (cur.loc) {
                    .seg_row => |sr| _ = self.segments.items[sr.seg].segment.readRowVector(sr.row, o),
                    .tail => |te| @memcpy(o[0..self.dims], te.vector),
                    .seg_tomb => unreachable,
                }
            }
        }
        return .{ .kind = cur.kind, .revision = cur.revision, .partition = cur.partition };
    }

    /// Number of ids with a current entry (rows and tombstones).
    pub fn idCount(self: *const Store) usize {
        return self.index.count();
    }

    /// Pin the current snapshot and copy what an exact search reads: every sealed segment with its
    /// snapshot dead mask and the part entries of the authorised partitions, and every current tail
    /// row of an authorised partition. `authorised` is strictly ascending; null means all. An empty
    /// store allocates nothing.
    pub fn pin(self: *Store, authorised: ?[]const u32) Error!Pinned {
        if (self.broken) return error.Corrupt;
        if (authorised) |list| {
            if (list.len > 1) for (list[1..], 0..) |p, i| if (p <= list[i]) return error.UnsortedPartitions;
        }
        var out: Pinned = .{ .snapshot = self.snapshot() };
        if (self.segments.items.len == 0 and self.pubs.items.len == 0) return out;
        out.arena = std.heap.ArenaAllocator.init(self.allocator);
        errdefer out.arena.?.deinit();
        const a = out.arena.?.allocator();
        const held = try a.alloc(*Loaded, self.segments.items.len);
        const segs = try a.alloc(SegmentInput, self.segments.items.len);
        for (self.segments.items, 0..) |l, i| {
            var parts: std.ArrayList(ts.PartEntry) = .empty;
            for (0..l.segment.partCount()) |pi| {
                const pe = l.segment.partAt(pi);
                if (authorisedPartition(authorised, pe.partition)) try parts.append(a, pe);
            }
            segs[i] = .{ .segment = l.segment, .entry = l.entry, .dead = try a.dupe(u64, l.live_dead), .parts = parts.items, .q8 = if (l.table) |x| x.view else null };
        }
        var rows: std.ArrayList(TailRow) = .empty;
        for (self.pubs.items) |p| {
            for (p.entries) |*te| {
                if (te.kind != .row or !authorisedPartition(authorised, te.partition)) continue;
                const cur = self.index.get(te.id).?;
                if (cur.loc != .tail or cur.loc.tail != te) continue;
                try rows.append(a, .{ .id = try a.dupe(u8, te.id), .revision = te.revision, .partition = te.partition, .vector = try a.dupe(f32, te.vector) });
            }
        }
        for (self.segments.items, 0..) |l, i| {
            l.refs += 1;
            held[i] = l;
        }
        out.segments = segs;
        out.tail = rows.items;
        out.held = held;
        return out;
    }

    fn authorisedPartition(authorised: ?[]const u32, partition: u32) bool {
        const list = authorised orelse return true;
        return std.sort.binarySearch(u32, list, partition, struct {
            fn cmp(key: u32, item: u32) std.math.Order {
                return std.math.order(key, item);
            }
        }.cmp) != null;
    }

    // ---- put ------------------------------------------------------------------------------------

    fn entryId(e: Put) []const u8 {
        return switch (e) {
            .row => |r| r.id,
            .tombstone => |t| t.id,
        };
    }
    fn entryRevision(e: Put) u64 {
        return switch (e) {
            .row => |r| r.revision,
            .tombstone => |t| t.revision,
        };
    }

    fn validatePut(self: *const Store, e: Put) Error!void {
        if (!validId(entryId(e))) return error.InvalidId;
        if (entryRevision(e) == 0) return error.InvalidRevision;
        switch (e) {
            .row => |r| {
                if (r.vector.len != self.dims) return error.DimensionMismatch;
                for (r.vector) |v| if (!isFiniteBits(@bitCast(v))) return error.NonFinite;
            },
            .tombstone => {},
        }
    }

    /// Exact repeat of the current entry: same kind, revision, and for a row the same partition
    /// and every f32 bit.
    fn sameAsCurrent(self: *const Store, cur: Current, e: Put) bool {
        if (cur.kind != @as(Kind, e) or cur.revision != entryRevision(e)) return false;
        const r = switch (e) {
            .tombstone => return true,
            .row => |x| x,
        };
        if (cur.partition != r.partition) return false;
        switch (cur.loc) {
            .seg_row => |sr| {
                const seg = self.segments.items[sr.seg].segment;
                for (0..self.dims) |d| if (seg.rowCoordBits(sr.row, d) != floatsAsBits(r.vector, d)) return false;
            },
            .tail => |te| {
                for (0..self.dims) |d| if (floatsAsBits(te.vector, d) != floatsAsBits(r.vector, d)) return false;
            },
            .seg_tomb => unreachable,
        }
        return true;
    }

    /// Validate, classify and publish one batch as one publication. The whole put is refused on
    /// any invalid, duplicate or stale entry; repeats of the current entry append nothing.
    /// Returns only after PublishPort.publish returned (the durable acknowledgement).
    pub fn put(self: *Store, entries: []const Put) Error!PutResult {
        if (self.broken) return error.Corrupt;
        if (entries.len == 0) return error.EmptyPut;
        if (entries.len > std.math.maxInt(u32)) return error.InvalidConfig;
        for (entries) |e| try self.validatePut(e);
        const order = try self.allocator.alloc(u32, entries.len);
        defer self.allocator.free(order);
        for (order, 0..) |*o, i| o.* = @intCast(i);
        std.mem.sort(u32, order, entries, struct {
            fn lt(es: []const Put, x: u32, y: u32) bool {
                return std.mem.order(u8, entryId(es[x]), entryId(es[y])) == .lt;
            }
        }.lt);
        for (order[1..], 0..) |o, i| if (std.mem.eql(u8, entryId(entries[o]), entryId(entries[order[i]]))) return error.DuplicateId;

        const fresh = try self.allocator.alloc(bool, entries.len);
        defer self.allocator.free(fresh);
        var n_new: usize = 0;
        for (entries, 0..) |e, i| {
            fresh[i] = true;
            if (self.index.get(entryId(e))) |cur| {
                if (entryRevision(e) > cur.revision) {} else if (self.sameAsCurrent(cur, e)) {
                    fresh[i] = false;
                } else return error.StaleRevision;
            }
            if (fresh[i]) n_new += 1;
        }
        if (n_new == 0) return .{ .seq = null, .appended = 0, .repeated = @intCast(entries.len) };

        const p = try self.newPub(n_new);
        var p_owned = true;
        defer if (p_owned) self.freePub(p);
        const pa = p.arena.allocator();
        const records = try pa.alloc([]const u8, n_new);
        var k: usize = 0;
        for (entries, 0..) |e, i| {
            if (!fresh[i]) continue;
            const te = &p.entries[k];
            te.* = switch (e) {
                .row => |r| .{ .seq = 0, .kind = .row, .revision = r.revision, .partition = r.partition, .id = try pa.dupe(u8, r.id), .vector = try pa.dupe(f32, r.vector) },
                .tombstone => |t| .{ .seq = 0, .kind = .tombstone, .revision = t.revision, .partition = 0, .id = try pa.dupe(u8, t.id), .vector = &.{} },
            };
            const rec: tail.Record = .{ .space_id = self.space_id, .kind = te.kind, .revision = te.revision, .id = te.id, .partition = te.partition, .vector = te.vector };
            const len = tail.encodedLen(rec) catch return error.Corrupt;
            records[k] = tail.encode(rec, try pa.alloc(u8, len)) catch return error.Corrupt;
            p.bytes += len;
            k += 1;
        }
        var mbuf: [mf.header_bytes]u8 = undefined;
        const genesis: ?[]const u8 = if (self.has_manifest) null else mf.encode(self.genesisInput(), &mbuf) catch return error.Corrupt;
        try self.pubs.ensureUnusedCapacity(self.allocator, 1);
        try self.index.ensureUnusedCapacity(self.allocator, @intCast(n_new));

        const seq = try self.publisher.publish(.{ .tail = records, .manifest = genesis });
        // Committed: from here on nothing may fail except a broken port contract.
        if (seq <= self.last_seq) {
            self.broken = true;
            return error.Corrupt;
        }
        p_owned = false;
        self.applyPub(p, seq);
        if (genesis) |g| self.adoptGenesis(g);
        return .{ .seq = seq, .appended = @intCast(n_new), .repeated = @intCast(entries.len - n_new) };
    }

    fn genesisInput(self: *const Store) mf.Input {
        return .{ .space_id = self.space_id, .definition_id = self.definition_id, .generation = 0, .sealed_through = 0, .segments = &.{} };
    }

    fn adoptGenesis(self: *Store, bytes: []const u8) void {
        var id: mf.ManifestId = undefined;
        id[0] = alg_sha256;
        Sha256.hash(bytes, id[1..], .{});
        self.manifest_id = id;
        self.has_manifest = true;
        self.generation = 0;
        self.sealed_through = 0;
    }

    fn newPub(self: *Store, n: usize) Allocator.Error!*Pub {
        const p = try self.allocator.create(Pub);
        p.* = .{ .seq = 0, .arena = std.heap.ArenaAllocator.init(self.allocator), .entries = &.{}, .bytes = 0 };
        errdefer self.freePub(p);
        p.entries = try p.arena.allocator().alloc(TailEntry, n);
        return p;
    }

    fn freePub(self: *Store, p: *Pub) void {
        p.arena.deinit();
        self.allocator.destroy(p);
    }

    /// Infallible: capacity for the pub and its index entries was reserved.
    fn applyPub(self: *Store, p: *Pub, seq: u64) void {
        p.seq = seq;
        self.last_seq = seq;
        for (p.entries) |*te| {
            te.seq = seq;
            const gop = self.index.getOrPutAssumeCapacity(te.id);
            var seg_row: ?SegRow = null;
            if (gop.found_existing) {
                seg_row = gop.value_ptr.seg_row;
                if (seg_row) |sr| setBit(self.segments.items[sr.seg].live_dead, sr.row);
            }
            gop.key_ptr.* = te.id;
            gop.value_ptr.* = .{ .kind = te.kind, .revision = te.revision, .partition = te.partition, .loc = .{ .tail = te }, .seg_row = seg_row };
        }
        self.pubs.appendAssumeCapacity(p);
        self.tail_entries += p.entries.len;
        self.tail_bytes += p.bytes;
    }

    // ---- seal -----------------------------------------------------------------------------------

    /// Seal the shortest run of whole tail publications that reaches a limit (see the file
    /// comment). Returns null when no seal is due (or the due run holds tombstones only and no
    /// later publication adds a row).
    pub fn sealIfDue(self: *Store) Error!?SealResult {
        if (self.broken) return error.Corrupt;
        if (!self.sealDue()) return null;
        const a = self.allocator;

        // 1. the run: shortest prefix reaching a limit, extended until its last entries hold a row.
        var latest: std.StringHashMapUnmanaged(*const TailEntry) = .empty;
        defer latest.deinit(a);
        var k: usize = 0;
        var run_rows: u64 = 0;
        var run_bytes: u64 = 0;
        while (k < self.pubs.items.len and run_rows < self.limits.tail_seal_rows and run_bytes < self.limits.tail_seal_bytes) : (k += 1) {
            run_rows += self.pubs.items[k].entries.len;
            run_bytes += self.pubs.items[k].bytes;
        }
        for (self.pubs.items[0..k]) |p| for (p.entries) |*te| try latest.put(a, te.id, te);
        while (countRows(&latest) == 0) {
            if (k == self.pubs.items.len) return null;
            for (self.pubs.items[k].entries) |*te| try latest.put(a, te.id, te);
            k += 1;
        }
        const seq_lo = self.pubs.items[0].seq;
        const seq_hi = self.pubs.items[k - 1].seq;

        // 2. truth segment: per id the run's last entry, rows by (partition, id), tombstones by id.
        const n_rows = countRows(&latest);
        const n_tombs = latest.count() - n_rows;
        if (n_rows > std.math.maxInt(u32) or n_tombs > std.math.maxInt(u32)) return error.Corrupt;
        const rows = try a.alloc(ts.Row, n_rows);
        defer a.free(rows);
        const tombs = try a.alloc(ts.Tombstone, n_tombs);
        defer a.free(tombs);
        {
            var ri: usize = 0;
            var ti: usize = 0;
            var it = latest.valueIterator();
            while (it.next()) |te_ptr| {
                const te = te_ptr.*;
                if (te.kind == .row) {
                    rows[ri] = .{ .partition = te.partition, .id = te.id, .revision = te.revision, .vector = te.vector };
                    ri += 1;
                } else {
                    tombs[ti] = .{ .id = te.id, .revision = te.revision };
                    ti += 1;
                }
            }
        }
        std.mem.sort(ts.Row, rows, {}, struct {
            fn lt(_: void, x: ts.Row, y: ts.Row) bool {
                if (x.partition != y.partition) return x.partition < y.partition;
                return std.mem.order(u8, x.id, y.id) == .lt;
            }
        }.lt);
        std.mem.sort(ts.Tombstone, tombs, {}, struct {
            fn lt(_: void, x: ts.Tombstone, y: ts.Tombstone) bool {
                return std.mem.order(u8, x.id, y.id) == .lt;
            }
        }.lt);
        const input: ts.Input = .{ .space_id = self.space_id, .dims = self.dims, .rows = rows, .tombstones = tombs };
        const seg_len = ts.encodedLen(input) catch return error.Corrupt;
        const seg_bytes = try a.alloc(u8, seg_len);
        var seg_owned = true;
        defer if (seg_owned) a.free(seg_bytes);
        _ = ts.encode(input, seg_bytes) catch return error.Corrupt;
        const segment = ts.decode(seg_bytes) catch return error.Corrupt;
        const truth_addr = try self.blob.put(seg_bytes);

        // 3. dead bitmaps of older segments: the newest segment row of every id in the run.
        const n_old = self.segments.items.len;
        const new_dead = try a.alloc(?[]u64, n_old);
        defer {
            for (new_dead) |w| if (w) |x| a.free(x);
            a.free(new_dead);
        }
        @memset(new_dead, null);
        {
            var it = latest.keyIterator();
            while (it.next()) |key| {
                const cur = self.index.get(key.*).?;
                const sr = cur.seg_row orelse continue;
                if (new_dead[sr.seg] == null) new_dead[sr.seg] = try a.dupe(u64, self.segments.items[sr.seg].persisted);
                setBit(new_dead[sr.seg].?, sr.row);
            }
        }
        const entries = try a.alloc(mf.SegmentEntry, n_old + 1);
        defer a.free(entries);
        var dead_updates: u32 = 0;
        for (self.segments.items, 0..) |l, i| {
            entries[i] = l.entry;
            const words = new_dead[i] orelse continue;
            if (std.mem.eql(u64, words, l.persisted)) continue;
            const blob_len = dead.encodedLen(l.segment.row_count);
            const buf = try a.alloc(u8, blob_len);
            defer a.free(buf);
            const bytes = dead.encode(l.entry.truth_digest, l.segment.row_count, words, buf) catch return error.Corrupt;
            entries[i].dead_addr = try self.blob.put(bytes);
            entries[i].dead_count = dead.countDead(l.segment.row_count, words) catch return error.Corrupt;
            dead_updates += 1;
        }
        entries[n_old] = .{ .truth_addr = truth_addr, .truth_digest = segment.digest, .seq_lo = seq_lo, .seq_hi = seq_hi, .rows = segment.row_count, .tombs = segment.tomb_count, .dead_count = 0, .dead_addr = mf.zero_addr };

        // 4. manifest generation + 1, published in one commit after every blob it names is durable.
        const m_input: mf.Input = .{ .space_id = self.space_id, .definition_id = self.definition_id, .generation = self.generation + 1, .sealed_through = seq_hi, .segments = entries };
        const m_len = mf.encodedLen(m_input) catch return error.Corrupt;
        const m_bytes = try a.alloc(u8, m_len);
        defer a.free(m_bytes);
        _ = mf.encode(m_input, m_bytes) catch return error.Corrupt;
        const m_id = mf.manifestId(m_input) catch return error.Corrupt;
        const loaded = try Loaded.create(a, seg_bytes, segment, entries[n_old]);
        seg_owned = false;
        var loaded_owned = true;
        defer if (loaded_owned) loaded.unref();
        try self.segments.ensureUnusedCapacity(a, 1);

        const seq = try self.publisher.publish(.{ .manifest = m_bytes });
        if (seq <= self.last_seq) {
            self.broken = true;
            return error.Corrupt;
        }
        self.last_seq = seq;

        // 5. apply (infallible).
        loaded_owned = false;
        for (self.segments.items, 0..) |l, i| {
            if (new_dead[i]) |words| {
                if (!std.mem.eql(u64, words, l.persisted)) {
                    a.free(l.persisted);
                    l.persisted = words;
                    new_dead[i] = null;
                }
            }
            l.entry = entries[i];
        }
        const j: u32 = @intCast(n_old);
        self.segments.appendAssumeCapacity(loaded);
        for (0..segment.row_count) |r| {
            const id = segment.rowId(r);
            const e = self.index.getEntry(id).?;
            const te = e.value_ptr.loc.tail;
            if (te.seq <= seq_hi) {
                e.value_ptr.loc = .{ .seg_row = .{ .seg = j, .row = @intCast(r) } };
                e.key_ptr.* = id;
            } else setBit(loaded.live_dead, @intCast(r));
            e.value_ptr.seg_row = .{ .seg = j, .row = @intCast(r) };
        }
        var tit = segment.tombstones();
        while (tit.next()) |t| {
            const e = self.index.getEntry(t.id).?;
            if (e.value_ptr.loc.tail.seq <= seq_hi) {
                e.value_ptr.loc = .{ .seg_tomb = j };
                e.key_ptr.* = t.id;
            }
            e.value_ptr.seg_row = null;
        }
        for (self.pubs.items[0..k]) |p| {
            self.tail_entries -= p.entries.len;
            self.tail_bytes -= p.bytes;
            self.freePub(p);
        }
        std.mem.copyForwards(*Pub, self.pubs.items[0 .. self.pubs.items.len - k], self.pubs.items[k..]);
        self.pubs.shrinkRetainingCapacity(self.pubs.items.len - k);
        self.generation += 1;
        self.sealed_through = seq_hi;
        self.manifest_id = m_id;
        self.has_manifest = true;
        self.retryDerived();
        return .{ .generation = self.generation, .sealed_through = seq_hi, .seq_lo = seq_lo, .truth_addr = truth_addr, .truth_digest = segment.digest, .rows = segment.row_count, .tombs = segment.tomb_count, .dead_updates = dead_updates };
    }

    fn countRows(latest: *const std.StringHashMapUnmanaged(*const TailEntry)) usize {
        var n: usize = 0;
        var it = latest.valueIterator();
        while (it.next()) |te| {
            if (te.*.kind == .row) n += 1;
        }
        return n;
    }

    // ---- recovery -------------------------------------------------------------------------------

    fn loadManifest(self: *Store, bytes: []const u8) Error!void {
        const m = mf.decode(bytes) catch return error.Corrupt;
        if (!std.mem.eql(u8, &m.space_id, &self.space_id)) return error.SpaceMismatch;
        if (!std.mem.eql(u8, &m.definition_id, &self.definition_id)) return error.DefinitionMismatch;
        const a = self.allocator;
        try self.segments.ensureTotalCapacity(a, m.segmentCount());
        for (0..m.segmentCount()) |i| {
            const entry = m.segmentAt(i);
            const seg_bytes = self.blob.get(a, entry.truth_addr, null) catch |err| return if (err == error.NotFound) error.Corrupt else err;
            var owned = true;
            defer if (owned) a.free(seg_bytes);
            const segment = ts.decode(seg_bytes) catch return error.Corrupt;
            if (!std.mem.eql(u8, &segment.digest, &entry.truth_digest)) return error.Corrupt;
            if (!std.mem.eql(u8, &segment.space_id, &self.space_id)) return error.SpaceMismatch;
            if (segment.dims != self.dims or segment.row_count != entry.rows or segment.tomb_count != entry.tombs) return error.Corrupt;
            const l = try Loaded.create(a, seg_bytes, segment, entry);
            owned = false;
            self.segments.appendAssumeCapacity(l);
            if (entry.dead_count != 0) {
                const dbytes = self.blob.get(a, entry.dead_addr, null) catch |err| return if (err == error.NotFound) error.Corrupt else err;
                defer a.free(dbytes);
                const v = dead.decodeFor(dbytes, entry) catch return error.Corrupt;
                _ = v.copyWords(l.persisted);
                @memcpy(l.live_dead, l.persisted);
            }
        }
        // Rebuild the id index from the segments and recompute every dead bitmap (section 5.7).
        const expected = try a.alloc([]u64, self.segments.items.len);
        var made: usize = 0;
        defer {
            for (expected[0..made]) |w| a.free(w);
            a.free(expected);
        }
        for (self.segments.items) |l| {
            expected[made] = try a.alloc(u64, l.persisted.len);
            @memset(expected[made], 0);
            made += 1;
        }
        for (self.segments.items, 0..) |l, si| {
            const j: u32 = @intCast(si);
            const seg = l.segment;
            for (0..seg.partCount()) |pi| {
                const pe = seg.partAt(pi);
                for (pe.first_row..pe.first_row + pe.row_count) |r| {
                    const id = seg.rowId(r);
                    const gop = try self.index.getOrPut(a, id);
                    if (gop.found_existing) {
                        if (seg.rowRevision(r) <= gop.value_ptr.revision) return error.Corrupt;
                        if (gop.value_ptr.seg_row) |sr| setBit(expected[sr.seg], sr.row);
                    }
                    gop.key_ptr.* = id;
                    const at: SegRow = .{ .seg = j, .row = @intCast(r) };
                    gop.value_ptr.* = .{ .kind = .row, .revision = seg.rowRevision(r), .partition = pe.partition, .loc = .{ .seg_row = at }, .seg_row = at };
                }
            }
            var tit = seg.tombstones();
            while (tit.next()) |t| {
                const gop = try self.index.getOrPut(a, t.id);
                if (gop.found_existing) {
                    if (t.revision <= gop.value_ptr.revision) return error.Corrupt;
                    if (gop.value_ptr.seg_row) |sr| setBit(expected[sr.seg], sr.row);
                }
                gop.key_ptr.* = t.id;
                gop.value_ptr.* = .{ .kind = .tombstone, .revision = t.revision, .partition = 0, .loc = .{ .seg_tomb = j }, .seg_row = null };
            }
        }
        for (self.segments.items, expected) |l, want| if (!std.mem.eql(u64, l.persisted, want)) return error.Corrupt;
        self.has_manifest = true;
        self.generation = m.generation;
        self.sealed_through = m.sealed_through;
        self.manifest_id = m.manifest_id;
        self.last_seq = @max(self.last_seq, m.sealed_through);
    }

    fn replayPublication(self: *Store, seq: u64, records: []const []const u8) Error!void {
        if (seq == 0 or records.len == 0) return error.Corrupt;
        if (seq <= self.sealed_through) {
            if (seq > self.last_seq) self.last_seq = seq;
            return;
        }
        if (seq <= self.last_seq) return error.Corrupt;
        const p = try self.newPub(records.len);
        var p_owned = true;
        defer if (p_owned) self.freePub(p);
        const pa = p.arena.allocator();
        for (records, 0..) |bytes, i| {
            const v = tail.decode(bytes) catch return error.Corrupt;
            if (!std.mem.eql(u8, &v.space_id, &self.space_id)) return error.SpaceMismatch;
            if (v.kind == .row and v.dims != self.dims) return error.Corrupt;
            for (p.entries[0..i]) |prev| if (std.mem.eql(u8, prev.id, v.id)) return error.Corrupt;
            if (self.index.get(v.id)) |cur| if (v.revision <= cur.revision) return error.Corrupt;
            const vec: []f32 = if (v.kind == .row) try pa.alloc(f32, v.dims) else &.{};
            if (v.kind == .row) _ = v.readVector(vec);
            p.entries[i] = .{ .seq = seq, .kind = v.kind, .revision = v.revision, .partition = v.partition, .id = try pa.dupe(u8, v.id), .vector = vec };
            p.bytes += bytes.len;
        }
        try self.pubs.ensureUnusedCapacity(self.allocator, 1);
        try self.index.ensureUnusedCapacity(self.allocator, @intCast(records.len));
        p_owned = false;
        self.applyPub(p, seq);
    }
};
