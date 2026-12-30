//! Canopy CV-02: canonical codec of the immutable vector truth segment `rural.canopy.vector-truth/1`
//! (master spec chapter 21 section 5.1; framing section 5; data model sections 3.3-3.5;
//! D-R50, D-R56, D-R57; RF-176, RF-183, RF-184).
//! Pure: imports std, src/query/vector_space.zig and src/query/vector_merkle.zig; no IO, no
//! allocation, caller buffers.
//!
//! Layout, all integers little-endian, floats only as IEEE-754 binary32 bit patterns:
//!   u8 len(domain) || domain (27 B) || u8 alg_id (1 = SHA-256)          29 B
//!   space_id          33 B  u8 alg_id (1) || 32 B                       (src/query/vector_space.zig)
//!   le32 dims         1..65536 (vector_space.max_dims)
//!   u8 element_type   1 = f32 (vector_space.ElementType.f32)
//!   le32 row_count    1..2^32-1
//!   le32 tomb_count   0..2^32-1
//!   le32 part_count   1..row_count
//!   part directory    part_count x 45 B, strictly ascending partition:
//!                     le32 partition || le32 first_row || le32 row_count || merkle_root[33]
//!   id offsets        (row_count + 1) x le32 (byte offsets into id heap; offsets[0] == 0)
//!   revisions         row_count x le64 (each >= 1)
//!   tombstones        tomb_count entries, strictly ascending id bytes:
//!                     le16 id_len || id || le64 revision (id 1..160 B valid UTF-8, revision >= 1)
//!   id heap           id_offsets[row_count] bytes (concatenated row ids, each 1..160 B valid UTF-8)
//!   zero padding      0..63 zero bytes to a 64-byte boundary from segment byte 0
//!   vector table      row_count x dims x le32 bit patterns, row-major (all finite; -0 kept)
//!   digest            33 B  u8 alg_id (1) || SHA-256(all preceding bytes)
//!
//! Rules: rows strictly ascending by (partition, id bytes); an id occurs at most once per segment
//! (row or tombstone); every part's merkle_root equals the V-MERKLE root over its rows
//! (src/query/vector_merkle.zig:142). Decode is strict: exact length, valid framing and digest,
//! zero padding, canonical order, finite values, verified part Merkle roots, no trailing byte;
//! returns a borrowed view over the input bytes.
const std = @import("std");
const vs = @import("../../../query/vector_space.zig");
const vm = @import("../../../query/vector_merkle.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const domain = "rural.canopy.vector-truth/1";
comptime {
    if (domain.len != 27) @compileError("rural.canopy.vector-truth/1 is 27 bytes");
}
pub const alg_sha256: u8 = 1;
comptime {
    if (alg_sha256 != vs.alg_sha256 or alg_sha256 != vm.alg_sha256) @compileError("alg_sha256 mismatch");
}

pub const space_id_bytes: usize = @sizeOf(vs.SpaceId);
pub const digest_bytes: usize = 1 + Sha256.digest_length;
pub const merkle_root_bytes: usize = @sizeOf(vm.Root);
pub const max_dims: u32 = vs.max_dims;
pub const max_id_bytes: usize = vm.max_id_bytes;
pub const part_entry_bytes: usize = 4 + 4 + 4 + merkle_root_bytes;
pub const framing_bytes: usize = 1 + domain.len + 1;
pub const header_bytes: usize = framing_bytes + space_id_bytes + 4 + 1 + 4 + 4 + 4;
pub const alignment_bytes: usize = 64;

comptime {
    if (space_id_bytes != 33 or digest_bytes != 33 or merkle_root_bytes != 33) @compileError("33-byte digest sizes");
    if (part_entry_bytes != 45) @compileError("part entry is 45 bytes");
    if (header_bytes != 79) @compileError("truth segment header is 79 bytes");
}

pub const SpaceId = vs.SpaceId;
pub const Digest = [digest_bytes]u8;
pub const MerkleRoot = vm.Root;

pub const Row = struct {
    partition: u32,
    id: []const u8,
    revision: u64,
    vector: []const f32,
};

pub const Tombstone = struct {
    id: []const u8,
    revision: u64,
};

pub const Input = struct {
    space_id: SpaceId,
    dims: u32,
    rows: []const Row,
    tombstones: []const Tombstone = &.{},
};

pub const PartEntry = struct {
    partition: u32,
    first_row: u32,
    row_count: u32,
    merkle_root: MerkleRoot,
};

/// Typed refusals: no partial result is ever returned.
pub const Error = error{
    /// Input shorter than the segment it announces, or caller output buffer too small.
    Truncated,
    /// Bytes after the trailing 33-byte digest.
    TrailingByte,
    WrongDomain,
    WrongAlg,
    /// Unknown element_type byte.
    UnknownCode,
    InvalidDims,
    /// row_count == 0 (format requires 1..2^32-1).
    EmptySegment,
    /// Part directory empty, not strictly ascending by partition, or not covering 0..row_count.
    InvalidPartDirectory,
    /// Empty, > 160 bytes, or invalid UTF-8 id.
    InvalidId,
    /// Revision == 0 (must be >= 1).
    InvalidRevision,
    /// Rows not strictly ascending by (partition, id bytes).
    UnsortedRows,
    /// Tombstones not strictly ascending by id bytes.
    UnsortedTombstones,
    /// An id appears more than once in the segment (row/row, tomb/tomb, or row/tombstone).
    DuplicateId,
    /// Row vector length differs from header dims.
    DimensionMismatch,
    /// Vector contains NaN, +Inf, or -Inf.
    NonFinite,
    /// Non-zero byte in the 64-byte alignment padding before the vector table.
    NonZeroPadding,
    /// Non-canonical offsets or overflow of format integer bounds.
    NonCanonical,
    /// Trailing 33-byte digest does not match SHA-256 of preceding bytes.
    BadDigest,
    /// Part merkle_root does not equal the V-MERKLE root over its rows.
    BadMerkleRoot,
};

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

fn align64(offset: usize) Error!usize {
    const rem = offset % alignment_bytes;
    if (rem == 0) return offset;
    return std.math.add(usize, offset, alignment_bytes - rem) catch return error.NonCanonical;
}

/// Streaming V-MERKLE binary tree accumulator (identical to vector_merkle.rootOfLeaves for all
/// counts 1..2^32-1, using 33 stack hashes and zero heap allocation).
const MerkleStream = struct {
    peaks: [33]vm.Hash = undefined,
    count: u32 = 0,

    fn push(self: *MerkleStream, leaf: vm.Hash) void {
        var cur = leaf;
        var bit: usize = 0;
        var c = self.count;
        while ((c & 1) == 1) {
            cur = vm.nodeHash(self.peaks[bit], cur);
            c >>= 1;
            bit += 1;
        }
        self.peaks[bit] = cur;
        self.count += 1;
    }

    fn finish(self: *const MerkleStream) MerkleRoot {
        if (self.count == 0) return vm.publish(vm.emptyHash());
        var has_acc = false;
        var acc: vm.Hash = undefined;
        var c = self.count;
        var bit: usize = 0;
        while (c > 0) : ({
            c >>= 1;
            bit += 1;
        }) {
            if ((c & 1) == 1) {
                if (!has_acc) {
                    acc = self.peaks[bit];
                    has_acc = true;
                } else {
                    acc = vm.nodeHash(self.peaks[bit], acc);
                }
            }
        }
        return vm.publish(acc);
    }
};

fn putIntHash(h: *Sha256, comptime T: type, value: T) void {
    var buf: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &buf, value, .little);
    h.update(&buf);
}

/// Computes the exact V-MERKLE leaf hash (src/query/vector_merkle.zig:72) directly from the raw
/// little-endian f32 bit-pattern bytes of a row, without allocating or copying into a float slice.
fn leafHashFromRawBytes(space_id: SpaceId, id: []const u8, revision: u64, dims: u32, raw_vector: []const u8) vm.Hash {
    var h = Sha256.init(.{});
    h.update(&[_]u8{@intCast(vm.leaf_domain.len)});
    h.update(vm.leaf_domain);
    h.update(&[_]u8{vm.alg_sha256});
    h.update(&space_id);
    putIntHash(&h, u16, @intCast(id.len));
    h.update(id);
    putIntHash(&h, u64, revision);
    h.update(&[_]u8{@intFromEnum(vs.ElementType.f32)});
    putIntHash(&h, u32, dims);
    h.update(raw_vector);
    var out: vm.Hash = undefined;
    h.final(&out);
    return out;
}

/// Compute the V-MERKLE root over a contiguous slice of rows belonging to one part (strictly
/// ascending by id bytes). Pure, zero allocation.
pub fn computePartRoot(space_id: SpaceId, rows: []const Row) Error!MerkleRoot {
    if (space_id[0] != alg_sha256) return error.WrongAlg;
    if (rows.len > std.math.maxInt(u32)) return error.NonCanonical;
    var stream: MerkleStream = .{};
    for (rows, 0..) |r, i| {
        if (!validId(r.id)) return error.InvalidId;
        if (r.revision == 0) return error.InvalidRevision;
        if (r.vector.len == 0 or r.vector.len > max_dims) return error.InvalidDims;
        if (i > 0) switch (std.mem.order(u8, rows[i - 1].id, r.id)) {
            .lt => {},
            .eq => return error.DuplicateId,
            .gt => return error.UnsortedRows,
        };
        const leaf = vm.leafHash(space_id, .{ .id = r.id, .revision = r.revision, .vector = r.vector }) catch |err| switch (err) {
            error.InvalidInput => return error.NonFinite,
            error.DuplicateId => return error.DuplicateId,
            error.UnsortedInput => return error.UnsortedRows,
        };
        stream.push(leaf);
    }
    return stream.finish();
}

const LayoutPlan = struct {
    part_count: u32,
    tomb_bytes: usize,
    id_heap_len: u32,
    unpadded_end: usize,
    vector_table_offset: usize,
    total_len: usize,
};

fn rowSliceContainsId(rows: []const Row, target: []const u8) bool {
    var lo: usize = 0;
    var hi: usize = rows.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        switch (std.mem.order(u8, rows[mid].id, target)) {
            .eq => return true,
            .lt => lo = mid + 1,
            .gt => hi = mid,
        }
    }
    return false;
}

fn validateAndPlan(input: Input) Error!LayoutPlan {
    if (input.space_id[0] != alg_sha256) return error.WrongAlg;
    if (input.dims == 0 or input.dims > max_dims) return error.InvalidDims;
    if (input.rows.len == 0) return error.EmptySegment;
    if (input.rows.len > std.math.maxInt(u32)) return error.NonCanonical;
    if (input.tombstones.len > std.math.maxInt(u32)) return error.NonCanonical;

    var part_count: u32 = 1;
    var id_heap_len_u64: u64 = 0;

    for (input.rows, 0..) |r, i| {
        if (!validId(r.id)) return error.InvalidId;
        if (r.revision == 0) return error.InvalidRevision;
        if (r.vector.len != input.dims) return error.DimensionMismatch;
        for (r.vector) |x| {
            if (!std.math.isFinite(x)) return error.NonFinite;
        }
        if (i > 0) {
            const prev = input.rows[i - 1];
            if (r.partition < prev.partition) return error.UnsortedRows;
            if (r.partition == prev.partition) {
                switch (std.mem.order(u8, prev.id, r.id)) {
                    .lt => {},
                    .eq => return error.DuplicateId,
                    .gt => return error.UnsortedRows,
                }
            } else {
                part_count += 1;
            }
        }
        id_heap_len_u64 += r.id.len;
        if (id_heap_len_u64 > std.math.maxInt(u32)) return error.NonCanonical;
    }

    // Validate tombstones (valid id, revision >= 1, strictly ascending by id).
    var tomb_bytes: usize = 0;
    for (input.tombstones, 0..) |t, i| {
        if (!validId(t.id)) return error.InvalidId;
        if (t.revision == 0) return error.InvalidRevision;
        if (i > 0) {
            switch (std.mem.order(u8, input.tombstones[i - 1].id, t.id)) {
                .lt => {},
                .eq => return error.DuplicateId,
                .gt => return error.UnsortedTombstones,
            }
        }
        tomb_bytes = std.math.add(usize, tomb_bytes, 2 + t.id.len + 8) catch return error.NonCanonical;
    }

    // Check cross-part duplicate IDs (rows in different partitions) without allocation.
    if (part_count > 1) {
        var p_start: usize = 0;
        while (p_start < input.rows.len) {
            var p_end = p_start + 1;
            while (p_end < input.rows.len and input.rows[p_end].partition == input.rows[p_start].partition) : (p_end += 1) {}
            const part_a = input.rows[p_start..p_end];

            var q_start = p_end;
            while (q_start < input.rows.len) {
                var q_end = q_start + 1;
                while (q_end < input.rows.len and input.rows[q_end].partition == input.rows[q_start].partition) : (q_end += 1) {}
                const part_b = input.rows[q_start..q_end];

                const smaller = if (part_a.len <= part_b.len) part_a else part_b;
                const larger = if (part_a.len <= part_b.len) part_b else part_a;
                for (smaller) |r| {
                    if (rowSliceContainsId(larger, r.id)) return error.DuplicateId;
                }
                q_start = q_end;
            }
            p_start = p_end;
        }
    }

    // Check row vs tombstone duplicate IDs without allocation.
    if (input.tombstones.len > 0) {
        var p_start: usize = 0;
        while (p_start < input.rows.len) {
            var p_end = p_start + 1;
            while (p_end < input.rows.len and input.rows[p_end].partition == input.rows[p_start].partition) : (p_end += 1) {}
            const part = input.rows[p_start..p_end];
            // Both `part` and `input.tombstones` are strictly ascending by id: two-pointer merge.
            var ri: usize = 0;
            var ti: usize = 0;
            while (ri < part.len and ti < input.tombstones.len) {
                switch (std.mem.order(u8, part[ri].id, input.tombstones[ti].id)) {
                    .eq => return error.DuplicateId,
                    .lt => ri += 1,
                    .gt => ti += 1,
                }
            }
            p_start = p_end;
        }
    }

    const row_count: usize = input.rows.len;
    const part_dir_bytes = std.math.mul(usize, part_count, part_entry_bytes) catch return error.NonCanonical;
    const id_offsets_bytes = std.math.mul(usize, row_count + 1, 4) catch return error.NonCanonical;
    const revisions_bytes = std.math.mul(usize, row_count, 8) catch return error.NonCanonical;
    const id_heap_len: u32 = @intCast(id_heap_len_u64);

    var off: usize = header_bytes;
    off = std.math.add(usize, off, part_dir_bytes) catch return error.NonCanonical;
    off = std.math.add(usize, off, id_offsets_bytes) catch return error.NonCanonical;
    off = std.math.add(usize, off, revisions_bytes) catch return error.NonCanonical;
    off = std.math.add(usize, off, tomb_bytes) catch return error.NonCanonical;
    const unpadded_end = std.math.add(usize, off, id_heap_len) catch return error.NonCanonical;
    const vector_table_offset = try align64(unpadded_end);
    const vec_elems = std.math.mul(usize, row_count, input.dims) catch return error.NonCanonical;
    const vec_bytes = std.math.mul(usize, vec_elems, 4) catch return error.NonCanonical;
    const digest_offset = std.math.add(usize, vector_table_offset, vec_bytes) catch return error.NonCanonical;
    const total_len = std.math.add(usize, digest_offset, digest_bytes) catch return error.NonCanonical;

    return .{
        .part_count = part_count,
        .tomb_bytes = tomb_bytes,
        .id_heap_len = id_heap_len,
        .unpadded_end = unpadded_end,
        .vector_table_offset = vector_table_offset,
        .total_len = total_len,
    };
}

/// Exact encoded byte length of `input`. Validates every rule before returning.
pub fn encodedLen(input: Input) Error!usize {
    const plan = try validateAndPlan(input);
    return plan.total_len;
}

const BufferSink = struct {
    out: []u8,
    at: usize = 0,

    fn byte(self: *BufferSink, v: u8) void {
        self.out[self.at] = v;
        self.at += 1;
    }

    fn bytes(self: *BufferSink, data: []const u8) void {
        @memcpy(self.out[self.at..][0..data.len], data);
        self.at += data.len;
    }

    fn zeros(self: *BufferSink, n: usize) void {
        @memset(self.out[self.at..][0..n], 0);
        self.at += n;
    }

    fn int(self: *BufferSink, comptime T: type, v: T) void {
        std.mem.writeInt(T, self.out[self.at..][0..@sizeOf(T)], v, .little);
        self.at += @sizeOf(T);
    }
};

/// Encode `input` into caller buffer `out`. On any validation error or short buffer, returns a
/// typed error and leaves `out` untouched.
pub fn encode(input: Input, out: []u8) Error![]u8 {
    const plan = try validateAndPlan(input);
    if (out.len < plan.total_len) return error.Truncated;

    var sink: BufferSink = .{ .out = out[0..plan.total_len] };

    // 1. Framing + Header (79 B)
    sink.byte(@intCast(domain.len));
    sink.bytes(domain);
    sink.byte(alg_sha256);
    sink.bytes(&input.space_id);
    sink.int(u32, input.dims);
    sink.byte(@intFromEnum(vs.ElementType.f32));
    sink.int(u32, @intCast(input.rows.len));
    sink.int(u32, @intCast(input.tombstones.len));
    sink.int(u32, plan.part_count);
    std.debug.assert(sink.at == header_bytes);

    // 2. Part directory (part_count x 45 B)
    var p_start: usize = 0;
    while (p_start < input.rows.len) {
        var p_end = p_start + 1;
        while (p_end < input.rows.len and input.rows[p_end].partition == input.rows[p_start].partition) : (p_end += 1) {}
        const part_rows = input.rows[p_start..p_end];
        var stream: MerkleStream = .{};
        for (part_rows) |r| {
            const leaf = vm.leafHash(input.space_id, .{
                .id = r.id,
                .revision = r.revision,
                .vector = r.vector,
            }) catch unreachable; // already validated
            stream.push(leaf);
        }
        const part_root = stream.finish();
        sink.int(u32, part_rows[0].partition);
        sink.int(u32, @intCast(p_start));
        sink.int(u32, @intCast(part_rows.len));
        sink.bytes(&part_root);
        p_start = p_end;
    }

    // 3. ID offsets ((row_count + 1) x le32)
    var id_off: u32 = 0;
    sink.int(u32, 0);
    for (input.rows) |r| {
        id_off += @intCast(r.id.len);
        sink.int(u32, id_off);
    }
    std.debug.assert(id_off == plan.id_heap_len);

    // 4. Revisions (row_count x le64)
    for (input.rows) |r| sink.int(u64, r.revision);

    // 5. Tombstones (ascending id: le16 len, id, le64 revision)
    for (input.tombstones) |t| {
        sink.int(u16, @intCast(t.id.len));
        sink.bytes(t.id);
        sink.int(u64, t.revision);
    }

    // 6. ID heap + zero padding to 64-byte boundary
    for (input.rows) |r| sink.bytes(r.id);
    std.debug.assert(sink.at == plan.unpadded_end);
    sink.zeros(plan.vector_table_offset - plan.unpadded_end);
    std.debug.assert(sink.at == plan.vector_table_offset);

    // 7. Vector table (row_count x dims x le32 bit patterns, row-major)
    for (input.rows) |r| {
        for (r.vector) |x| sink.int(u32, @bitCast(x));
    }

    // 8. Trailing 33-byte digest: alg_id || SHA-256(all preceding bytes)
    const digest_offset = sink.at;
    var hash: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(out[0..digest_offset], &hash, .{});
    sink.byte(alg_sha256);
    sink.bytes(&hash);
    std.debug.assert(sink.at == plan.total_len);
    return out[0..plan.total_len];
}

pub const TombstoneIterator = struct {
    bytes: []const u8,
    offset: usize,
    remaining: u32,

    pub fn next(self: *TombstoneIterator) ?Tombstone {
        if (self.remaining == 0) return null;
        const len: usize = readU16(self.bytes, self.offset);
        const id = self.bytes[self.offset + 2 ..][0..len];
        const rev = readU64(self.bytes, self.offset + 2 + len);
        self.offset += 2 + len + 8;
        self.remaining -= 1;
        return .{ .id = id, .revision = rev };
    }
};

/// Borrowed view over a strictly decoded `rural.canopy.vector-truth/1` segment.
/// Zero allocation; all slices borrow from `bytes`.
pub const Segment = struct {
    bytes: []const u8,
    space_id: SpaceId,
    dims: u32,
    row_count: u32,
    tomb_count: u32,
    part_count: u32,
    part_dir_offset: usize,
    id_offsets_offset: usize,
    revisions_offset: usize,
    tombstones_offset: usize,
    id_heap_offset: usize,
    id_heap_len: usize,
    vector_table_offset: usize,
    digest: Digest,

    pub fn partCount(self: Segment) usize {
        return self.part_count;
    }

    pub fn partAt(self: Segment, idx: usize) PartEntry {
        std.debug.assert(idx < self.part_count);
        const off = self.part_dir_offset + idx * part_entry_bytes;
        return .{
            .partition = readU32(self.bytes, off),
            .first_row = readU32(self.bytes, off + 4),
            .row_count = readU32(self.bytes, off + 8),
            .merkle_root = self.bytes[off + 12 ..][0..merkle_root_bytes].*,
        };
    }

    /// Binary search the part directory by `partition`. Returns the matching PartEntry or null.
    pub fn findPart(self: Segment, partition: u32) ?PartEntry {
        var lo: usize = 0;
        var hi: usize = self.part_count;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            const entry = self.partAt(mid);
            if (entry.partition == partition) return entry;
            if (entry.partition < partition) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        return null;
    }

    pub fn rowId(self: Segment, row_idx: usize) []const u8 {
        std.debug.assert(row_idx < self.row_count);
        const s: usize = readU32(self.bytes, self.id_offsets_offset + row_idx * 4);
        const e: usize = readU32(self.bytes, self.id_offsets_offset + (row_idx + 1) * 4);
        return self.bytes[self.id_heap_offset + s .. self.id_heap_offset + e];
    }

    pub fn rowRevision(self: Segment, row_idx: usize) u64 {
        std.debug.assert(row_idx < self.row_count);
        return readU64(self.bytes, self.revisions_offset + row_idx * 8);
    }

    /// Borrowed raw little-endian bytes (`dims * 4` bytes) of row `row_idx`'s vector.
    pub fn rowVectorBytes(self: Segment, row_idx: usize) []const u8 {
        std.debug.assert(row_idx < self.row_count);
        const stride = @as(usize, self.dims) * 4;
        const off = self.vector_table_offset + row_idx * stride;
        return self.bytes[off..][0..stride];
    }

    pub fn rowCoordBits(self: Segment, row_idx: usize, dim_idx: usize) u32 {
        std.debug.assert(row_idx < self.row_count and dim_idx < self.dims);
        const off = self.vector_table_offset + (row_idx * @as(usize, self.dims) + dim_idx) * 4;
        return readU32(self.bytes, off);
    }

    pub fn rowCoord(self: Segment, row_idx: usize, dim_idx: usize) f32 {
        return @bitCast(self.rowCoordBits(row_idx, dim_idx));
    }

    /// Copy row `row_idx`'s f32 coordinates into `out[0..dims]` (exact bit patterns preserved).
    pub fn readRowVector(self: Segment, row_idx: usize, out: []f32) []f32 {
        std.debug.assert(out.len >= self.dims);
        const dst = out[0..self.dims];
        for (dst, 0..) |*slot, j| slot.* = self.rowCoord(row_idx, j);
        return dst;
    }

    pub fn tombstones(self: Segment) TombstoneIterator {
        return .{
            .bytes = self.bytes,
            .offset = self.tombstones_offset,
            .remaining = self.tomb_count,
        };
    }

    fn partContainsId(self: Segment, part: PartEntry, target: []const u8) bool {
        var lo: usize = 0;
        var hi: usize = part.row_count;
        const base: usize = part.first_row;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            switch (std.mem.order(u8, self.rowId(base + mid), target)) {
                .eq => return true,
                .lt => lo = mid + 1,
                .gt => hi = mid,
            }
        }
        return false;
    }
};

/// Strict decoder for `rural.canopy.vector-truth/1`. Validates framing, exact length, trailing
/// SHA-256 digest, zero padding, part directory, row/tombstone ordering and global id uniqueness,
/// finite values, and every part's V-MERKLE root. Pure, zero allocation, returns a borrowed view.
pub fn decode(bytes: []const u8) Error!Segment {
    // 1. Framing and header
    if (bytes.len < 1) return error.Truncated;
    if (bytes[0] != domain.len) return error.WrongDomain;
    if (bytes.len < 1 + domain.len) return error.Truncated;
    if (!std.mem.eql(u8, bytes[1..][0..domain.len], domain)) return error.WrongDomain;
    if (bytes.len < framing_bytes) return error.Truncated;
    if (bytes[1 + domain.len] != alg_sha256) return error.WrongAlg;
    if (bytes.len < header_bytes) return error.Truncated;

    const space_id: SpaceId = bytes[framing_bytes..][0..space_id_bytes].*;
    if (space_id[0] != alg_sha256) return error.WrongAlg;
    const dims = readU32(bytes, framing_bytes + space_id_bytes);
    if (dims == 0 or dims > max_dims) return error.InvalidDims;
    const elem_type = bytes[framing_bytes + space_id_bytes + 4];
    if (elem_type != @intFromEnum(vs.ElementType.f32)) return error.UnknownCode;
    const row_count = readU32(bytes, framing_bytes + space_id_bytes + 5);
    if (row_count == 0) return error.EmptySegment;
    const tomb_count = readU32(bytes, framing_bytes + space_id_bytes + 9);
    const part_count = readU32(bytes, framing_bytes + space_id_bytes + 13);
    if (part_count == 0 or part_count > row_count) return error.InvalidPartDirectory;

    // 2. Compute section offsets and verify exact length
    const part_dir_offset = header_bytes;
    const part_dir_bytes = std.math.mul(usize, part_count, part_entry_bytes) catch return error.Truncated;
    const id_offsets_offset = std.math.add(usize, part_dir_offset, part_dir_bytes) catch return error.Truncated;
    const row_count_plus_1 = std.math.add(usize, row_count, 1) catch return error.Truncated;
    const id_offsets_bytes = std.math.mul(usize, row_count_plus_1, 4) catch return error.Truncated;
    const revisions_offset = std.math.add(usize, id_offsets_offset, id_offsets_bytes) catch return error.Truncated;
    const revisions_bytes = std.math.mul(usize, row_count, 8) catch return error.Truncated;
    const tombstones_offset = std.math.add(usize, revisions_offset, revisions_bytes) catch return error.Truncated;
    if (bytes.len < tombstones_offset) return error.Truncated;

    // Walk tombstone lengths to find id_heap_offset
    var cur = tombstones_offset;
    for (0..tomb_count) |_| {
        if (bytes.len - cur < 2) return error.Truncated;
        const tlen: usize = readU16(bytes, cur);
        cur += 2;
        const entry_tail = std.math.add(usize, tlen, 8) catch return error.Truncated;
        if (bytes.len - cur < entry_tail) return error.Truncated;
        cur += entry_tail;
    }
    const id_heap_offset = cur;
    const id_heap_len: usize = readU32(bytes, id_offsets_offset + @as(usize, row_count) * 4);
    const unpadded_end = std.math.add(usize, id_heap_offset, id_heap_len) catch return error.Truncated;
    if (bytes.len < unpadded_end) return error.Truncated;
    const vector_table_offset = align64(unpadded_end) catch return error.Truncated;
    const vec_elems = std.math.mul(usize, row_count, dims) catch return error.Truncated;
    const vec_bytes = std.math.mul(usize, vec_elems, 4) catch return error.Truncated;
    const digest_offset = std.math.add(usize, vector_table_offset, vec_bytes) catch return error.Truncated;
    const total_len = std.math.add(usize, digest_offset, digest_bytes) catch return error.Truncated;

    if (bytes.len < total_len) return error.Truncated;
    if (bytes.len > total_len) return error.TrailingByte;

    // 3. Trailing digest verification
    const digest: Digest = bytes[digest_offset..][0..digest_bytes].*;
    if (digest[0] != alg_sha256) return error.WrongAlg;
    var expected_hash: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(bytes[0..digest_offset], &expected_hash, .{});
    if (!std.mem.eql(u8, &expected_hash, digest[1..])) return error.BadDigest;

    // 4. Zero padding check
    for (bytes[unpadded_end..vector_table_offset]) |b| {
        if (b != 0) return error.NonZeroPadding;
    }

    const seg: Segment = .{
        .bytes = bytes,
        .space_id = space_id,
        .dims = dims,
        .row_count = row_count,
        .tomb_count = tomb_count,
        .part_count = part_count,
        .part_dir_offset = part_dir_offset,
        .id_offsets_offset = id_offsets_offset,
        .revisions_offset = revisions_offset,
        .tombstones_offset = tombstones_offset,
        .id_heap_offset = id_heap_offset,
        .id_heap_len = id_heap_len,
        .vector_table_offset = vector_table_offset,
        .digest = digest,
    };

    // 5. Part directory invariants (ascending partition, contiguous, non-empty, covers 0..row_count)
    var expected_first: u64 = 0;
    var prev_part: ?u32 = null;
    for (0..part_count) |p| {
        const pe = seg.partAt(p);
        if (prev_part) |pp| {
            if (pe.partition <= pp) return error.InvalidPartDirectory;
        }
        prev_part = pe.partition;
        if (pe.row_count == 0) return error.InvalidPartDirectory;
        if (pe.first_row != expected_first) return error.InvalidPartDirectory;
        expected_first += pe.row_count;
        if (pe.merkle_root[0] != alg_sha256) return error.WrongAlg;
    }
    if (expected_first != row_count) return error.InvalidPartDirectory;

    // 6. ID offsets, row IDs (1..160 B valid UTF-8), and revisions (>= 1)
    if (readU32(bytes, id_offsets_offset) != 0) return error.NonCanonical;
    for (0..row_count) |i| {
        const s: usize = readU32(bytes, id_offsets_offset + i * 4);
        const e: usize = readU32(bytes, id_offsets_offset + (i + 1) * 4);
        if (e < s or e > id_heap_len) return error.NonCanonical;
        const id = bytes[id_heap_offset + s .. id_heap_offset + e];
        if (!validId(id)) return error.InvalidId;
        if (readU64(bytes, revisions_offset + i * 8) == 0) return error.InvalidRevision;
    }

    // 7. Within-part strictly ascending IDs
    for (0..part_count) |p| {
        const pe = seg.partAt(p);
        const base: usize = pe.first_row;
        for (1..pe.row_count) |k| {
            switch (std.mem.order(u8, seg.rowId(base + k - 1), seg.rowId(base + k))) {
                .lt => {},
                .eq => return error.DuplicateId,
                .gt => return error.UnsortedRows,
            }
        }
    }

    // 8. Cross-part duplicate ID check (zero allocation)
    if (part_count > 1) {
        for (0..part_count) |p| {
            const pa = seg.partAt(p);
            for (p + 1..part_count) |q| {
                const pb = seg.partAt(q);
                const smaller = if (pa.row_count <= pb.row_count) pa else pb;
                const larger = if (pa.row_count <= pb.row_count) pb else pa;
                for (0..smaller.row_count) |k| {
                    if (seg.partContainsId(larger, seg.rowId(smaller.first_row + k))) return error.DuplicateId;
                }
            }
        }
    }

    // 9. Tombstones: valid id, revision >= 1, strictly ascending, and disjoint from all row IDs
    if (tomb_count > 0) {
        var it = seg.tombstones();
        var prev_tomb: ?[]const u8 = null;
        while (it.next()) |t| {
            if (!validId(t.id)) return error.InvalidId;
            if (t.revision == 0) return error.InvalidRevision;
            if (prev_tomb) |pt| {
                switch (std.mem.order(u8, pt, t.id)) {
                    .lt => {},
                    .eq => return error.DuplicateId,
                    .gt => return error.UnsortedTombstones,
                }
            }
            prev_tomb = t.id;
            for (0..part_count) |p| {
                if (seg.partContainsId(seg.partAt(p), t.id)) return error.DuplicateId;
            }
        }
    }

    // 10. Finite vector values and per-part V-MERKLE root verification
    for (0..part_count) |p| {
        const pe = seg.partAt(p);
        var stream: MerkleStream = .{};
        for (0..pe.row_count) |k| {
            const row_idx: usize = pe.first_row + k;
            const raw = seg.rowVectorBytes(row_idx);
            for (0..dims) |d| {
                if (!isFiniteBits(readU32(raw, d * 4))) return error.NonFinite;
            }
            stream.push(leafHashFromRawBytes(space_id, seg.rowId(row_idx), seg.rowRevision(row_idx), dims, raw));
        }
        const computed = stream.finish();
        if (!vm.eql(computed, pe.merkle_root)) return error.BadMerkleRoot;
    }

    return seg;
}
