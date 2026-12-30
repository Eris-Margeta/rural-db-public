//! Canopy CV-13: the bits encoder and sidecar (centre, rotate, nested planes, levels, kappa / h /
//! T / sum-v) and the plane-major blob codec `rural.canopy.vector-bits/1` (C-BITS; master spec
//! chapter 21 sections 4.3, 4.4 items 1-6, 4.6 item 6, 5, 5.4, 5.5; RF-180, RF-181, RF-194;
//! design note CANOPY-B F2, F6).
//!
//! Pure: caller buffers and a caller work area, no IO, no allocation; threads only in `build`
//! (count given by the caller). The output is a pure function of the inputs: the same bytes for
//! every thread count (each row is computed by one worker with one fixed operation list).
//! Float path: only IEEE binary64 +, -, *, /, @sqrt in round-to-nearest (no fused multiply-add,
//! no library transcendental), @abs, @floor, comparisons, the f64 -> f32 conversion, and the exact
//! directed helpers of q8.zig (addUp :192, addDown :204, mulUp :243, sqrtUp :267, divUp :351,
//! f64ToF32Up / f64ToF32Down, roundAccToF64Up / Down). Exact squared norms use the 576-bit
//! accumulator of src/query/vector_exact_acc.zig.
//!
//! Inputs: the truth rows (raw slices with the part directory, or a decoded truth segment), the
//! decoded C-Q8 blob of those rows (q8.zig `Blob`), the decoded C-ROT blob (rotation.zig
//! `Rotation`), and the definition's planes P and level table (definition2.zig `Bits`).
//!
//! Per part (rows n, q8 exponent e, dims D; blocks b of the rotation with start s_b, size n_b):
//!  1. Centre (section 4.4 item 1): k_i = divRoundHalfEven(S_i, n) with S_i the
//!     i64 sum of the part's q8 codes in dim i (graph_build.zig `divRoundHalfEven`: q =
//!     floorDiv(S, n), r = S - q*n, +1 if 2r > n or (2r = n and q odd)); c_i = k_i * 2^e (exact
//!     in binary64). Stored as the integer k_i (le32 i32, |k_i| <= 127); the rotated centre
//!     R c is rotation.zig `apply` of c (le64 binary64).
//!  2. Row: o = the stored f32 row (`dot`, `squared_l2`) or the canonical normalised row
//!     (`cosine`, q8.zig `normalizeRow`, the rows the q8 codes quantise). x = o - c (real);
//!     x64_i = fl(o_i - c_i); y = fl(R x64) in the order of rotation.zig `apply` (x'_i =
//!     x64[perm[i]], per block acc from +0, acc = acc + Q_ij * x'_j, j ascending). The build
//!     evaluates 16 rows at once in one vector lane each; every lane runs exactly that list.
//!  3. Nested planes (section 4.4 item 3), per row and block: t = 0; t = t + y_i * y_i (i
//!     ascending); step = (3.0 * sqrt(t)) / (sqrt(n_b) * 2^(P-1)); m_i = 0 if P = 1 or step = 0,
//!     else min(2^(P-1) - 1, floor(|y_i| / step)). Plane 0 bit i = 1 iff y_i < 0 (y_i is never
//!     -0: the accumulator starts at +0); planes 1..P-1 are the bits of m_i, most significant
//!     first. Bit i mod 64 of le64 word i / 64 is rotated coordinate i; padding bits are zero.
//!  4. Level (prefix d, planes p) (section 4.4 item 4): v_i = sign_i * (2 * (m_i >> (P - p)) + 1)
//!     for i < d, 0 elsewhere. The blocks of a level are those with s_b < d (mixed: the one
//!     block, its code truncated to the prefix; nested: whole blocks, d is a block boundary).
//!  5. Sidecar (section 4.4 item 5), per row, level and level block b (A_b = ||x_b||^2 exact in
//!     the accumulator over the block's source coordinates; A_rn, A_lo, A_hi its RN, RD, RU
//!     binary64; s^ = fl(sum v_i * y_i) over i in [s_b, min(s_b + n_b, d)), ascending; V = sum
//!     v_i^2, an exact integer):
//!       x_b = 0 (A_b = 0):                 kappa_b = h_b = 0; contributes 0 (not in T).
//!       not s_lo > 0 (marked uncovered):   kappa_b = h_b = 0; A_hi folded into T.
//!       otherwise (covered):               kappa_b = RN_f32(A_rn / s^);
//!                                          h_b = 0 if n_b = 1 (no Lemma-B term, CANOPY-B F2),
//!                                          else RU_f32(sqrtUp(max(0, RU(RU(k_up^2) * V) - A_lo)))
//!                                          with k_up = divUp(A_hi, s_lo).
//!     s_lo is a rigorous lower bound of <v_b, R_b x_b> for the real x and the stored Q read as
//!     exact reals: s_lo = RD(RD(s^ - E_sum) - RU(sqrtUp(V) * E_apply)) with
//!       E_sum   = RU(2 * gamma_len * s^) + len * 2^-1074 (recursive dot of len non-negative
//!                 terms, every v_i * y_i >= 0; 2 gamma >= gamma / (1 - gamma));
//!       E_apply = gamma_nb * sqrt(n_b * (1 + delta_b)) * X + n_b * 2^-1074 (section 4.6 item 6,
//!                 apply error of fl(Q x64)) + sqrt(1 + delta_b) * u * X (rounding of x64 = fl(o
//!                 - c), |fl(a) - a| <= u|a|) with X = RU(sqrtUp(A_hi) * (1 + 2u)) >= ||x64||,
//!                 gamma_k = k u / (1 - k u), u = 2^-53, every step rounded up.
//!     Since kappa = A / <v, y> and h^2 = kappa^2 ||v||^2 - kappa^2 <v, y>^2 / A = kappa^2 V - A,
//!     h_b bounds the Lemma-B h of the block from above for the real rotated row. h_b and T are
//!     the only fields that must bound; both are rounded up. Per row and level:
//!       T = RU_f32(sqrtUp(sum_up A_hi)) over the level's uncovered blocks and every block with
//!           s_b >= d (exact ||x_b|| of the unrotated row, so no apply error enters T);
//!       sum-v = sum_{i < d} v_i (i32, |sum-v| <= 15 * 65536).
//!     For `squared_l2`, per row: x_norm2_lo = RD_f32(RD(||x||^2)), x_norm2_hi = RU_f32(RU(||x||^2))
//!     from the exact accumulator of squaredL2(o, c) (CANOPY-B F6).
//!   kappa slack (section 4.3 `slack`, evaluation error): with s^ the computed dot on
//!     the computed row y, |kappa_b * s^ - A_b| <= kappa_rel_slack * A_b, kappa_rel_slack = 2^-23:
//!     A_rn = A(1 + e1), s^ = s(1 + e2) with |e2| <= gamma_len (non-negative terms), the quotient
//!     and the f32 conversion add (1 + e3)(1 + e4), |e1|, |e3| <= 2^-53, |e4| <= 2^-24, and
//!     gamma_len <= gamma_65536 < 2^-36; the product stays below 2^-24 + 2^-35 < 2^-23. The
//!     difference between y and the real R x is the apply error above; it is not in this slack.
//!   A value that does not fit (kappa_b, h_b, T or x_norm2_hi not finite in f32, kappa_b zero by
//!   underflow, or a directed helper outside its exact domain) refuses the build with
//!   error.OutOfRange: 0 NaN/Inf in any blob.
//!
//! C-BITS blob `rural.canopy.vector-bits/1`, integers little-endian, floats as IEEE bit patterns.
//! Section 5.4 lists truth digest, rotation digest, q8 digest, planes, level table and the per
//! part arrays; as the C-Q8 codec does (q8.zig header: metric, dims, row_count,
//! part_count), the header also carries the shape needed to parse the parts without the other
//! blobs; `bindingOf` and `decode` check those fields against the named C-Q8 and C-ROT blobs.
//!   u8 len(domain) = 26 || domain || u8 alg_id (1 = SHA-256)             28 B
//!   truth_digest 33 B || rotation_digest 33 B || q8_digest 33 B           (alg_id 1 || 32 B each)
//!   u8 metric (0 dot, 1 cosine, 2 squared_l2) || le32 dims (1..65536) || le32 row_count (>= 1)
//!   || le32 part_count (1..row_count)
//!   u8 layout (1 mixed, 2 nested) || le16 block_count (1..256) || block_count x le32 size
//!                                    (the rotation's blocks: each >= 1, sum = dims; mixed: 1)
//!   u8 planes (1..4) || u8 level_count (1..64) || level_count x (le32 prefix, u8 planes)
//!                                    strictly ascending by (prefix, planes); prefix 1..dims;
//!                                    planes 1..P; nested: prefix is a block boundary
//!   part directory                   part_count x le32 rows (each >= 1, sum = row_count)
//!   per part (n rows, W = ceil(dims / 64)):
//!     centre                         dims x le32 (i32 k_i in [-127, 127]; c_i = k_i * 2^e)
//!     rotated centre                 dims x le64 (binary64, finite)
//!     planes                         P x n x W le64, plane-major (plane, row, word)
//!     sidecar, per level l           n x (nb_l x (le32 kappa f32, le32 h f32), le32 T f32,
//!                                    le32 sum-v i32), nb_l = blocks with start < prefix_l
//!     [squared_l2] x_norm2           n x (le32 x_norm2_lo f32, le32 x_norm2_hi f32)
//!   digest                           33 B  u8 alg_id (1) || SHA-256(all preceding bytes)
//! Strict decode: exact length, known codes, canonical order, digest, padding bits zero, centre
//! in range, finite rotated centre, kappa, h, T, x_norm2 finite with sign bit clear, kappa = 0
//! implies h = 0, x_norm2_lo <= x_norm2_hi, every sum-v equal to the planes' sum, no trailing
//! byte. Every refusal is typed; no partial blob is ever returned.
const std = @import("std");
const builtin = @import("builtin");
const q8 = @import("q8.zig");
const rot = @import("rotation.zig");
const d2 = @import("definition2.zig");
const ts = @import("truth_segment.zig");
const gb = @import("graph_build.zig");
const vea = q8.exact_acc;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const domain = "rural.canopy.vector-bits/1";
comptime {
    if (domain.len != 26) @compileError("rural.canopy.vector-bits/1 is 26 bytes");
}
pub const alg_sha256: u8 = 1;
comptime {
    if (alg_sha256 != q8.alg_sha256 or alg_sha256 != rot.alg_sha256 or alg_sha256 != d2.alg_sha256) @compileError("alg_sha256 mismatch");
}

pub const Metric = q8.Metric;
pub const Layout = d2.Layout;
pub const Level = d2.Level;
pub const digest_bytes: usize = 1 + Sha256.digest_length;
pub const Digest = [digest_bytes]u8;
pub const framing_bytes: usize = 1 + domain.len + 1;
/// framing, three digests, metric, dims, row_count, part_count, layout, block_count.
pub const fixed_header_bytes: usize = framing_bytes + 3 * digest_bytes + 1 + 4 + 4 + 4 + 1 + 2;
pub const max_dims: u32 = d2.max_dims;
pub const max_planes: u8 = d2.max_planes;
pub const max_levels: usize = d2.max_levels;
pub const max_blocks: usize = d2.max_blocks;
pub const max_build_threads: usize = 64;
/// Rows evaluated together by one worker (one vector lane per row).
pub const batch_rows: usize = 16;
/// |kappa_b * <v_b, y_b> - ||x_b||^2| <= kappa_rel_slack * ||x_b||^2 on the computed row (see above).
pub const kappa_rel_slack: f64 = 0x1p-23;
pub const centre_max: i32 = 127;
const unit_roundoff: f64 = 0x1p-53;

comptime {
    if (framing_bytes != 28) @compileError("C-BITS framing is 28 bytes");
    if (fixed_header_bytes != 143) @compileError("C-BITS fixed header is 143 bytes");
}

/// Typed refusals: no partial result is ever returned.
pub const Error = error{
    /// Input shorter than the blob it announces, or a caller output buffer too small.
    Truncated,
    /// Bytes after the trailing digest.
    TrailingByte,
    WrongDomain,
    WrongAlg,
    /// Unknown metric or layout code.
    UnknownCode,
    /// A header field outside its range or inconsistent (dims, counts, block sizes, part rows).
    InvalidField,
    /// planes outside 1..4 (record or level).
    PlanesOutOfRange,
    /// Level table not canonical: order, prefix outside 1..dims, nested prefix off a block boundary.
    InvalidLevel,
    /// The truth digest differs from the expected one (or from the C-Q8 blob's).
    WrongTruthDigest,
    WrongRotationDigest,
    WrongQ8Digest,
    /// Trailing digest mismatch.
    BadDigest,
    /// A plane bit past dims is set.
    NonZeroPadding,
    /// A centre code outside [-127, 127].
    InvalidCentre,
    /// NaN or Inf in a stored float, or a non-finite input row.
    NonFinite,
    /// A negative (incl. -0) kappa, h, T or x_norm2; kappa = 0 with h != 0; x_norm2_lo > x_norm2_hi.
    InvalidStat,
    /// A stored sum-v differs from the sum of the level code read from the planes.
    SumMismatch,
    /// Input dims differ between rows, C-Q8 and C-ROT, or an output slice has the wrong length.
    DimensionMismatch,
    /// Part directory or row count differs from the C-Q8 blob.
    PartMismatch,
    /// Zero row in a cosine space.
    ZeroNorm,
    /// kappa, h, T or x_norm2_hi not representable as finite f32 (see the module comment).
    OutOfRange,
    /// The encoding does not fit in usize on this target.
    TooLarge,
    /// The work area is smaller than workLen.
    WorkTooSmall,
    ThreadSpawnFailed,
};

/// The parsed shape of one C-BITS blob (header fields plus derived per-level counts).
pub const Shape = struct {
    metric: Metric,
    dims: u32,
    row_count: u32,
    part_count: u32,
    layout: Layout,
    block_count: u16,
    block_sizes: [max_blocks]u32,
    planes: u8,
    level_count: u8,
    levels: [max_levels]Level,
    /// Number of blocks with start < prefix, per level.
    level_blocks: [max_levels]u16,
    /// Byte offset of level l's record inside one row's sidecar run (n x sum of strides).
    level_row_offset: [max_levels]u32,
    /// Sum of all level strides (bytes per row over all levels).
    row_sidecar_bytes: u32,

    pub fn words(self: *const Shape) usize {
        return (@as(usize, self.dims) + 63) / 64;
    }

    pub fn levelStride(self: *const Shape, l: usize) usize {
        return 8 * @as(usize, self.level_blocks[l]) + 8;
    }

    pub fn blockStart(self: *const Shape, b: usize) usize {
        var at: usize = 0;
        for (self.block_sizes[0..b]) |s| at += s;
        return at;
    }

    fn headerBytes(self: *const Shape) u64 {
        return fixed_header_bytes + 4 * @as(u64, self.block_count) + 2 + 5 * @as(u64, self.level_count) + 4 * @as(u64, self.part_count);
    }

    fn xNormBytesPerRow(self: *const Shape) u64 {
        return if (self.metric == .squared_l2) 8 else 0;
    }

    /// Bytes of one part with n rows.
    pub fn partBytes(self: *const Shape, n: u64) u64 {
        const d: u64 = self.dims;
        return 12 * d + n * (8 * @as(u64, self.planes) * self.words() + self.row_sidecar_bytes + self.xNormBytesPerRow());
    }

    fn planesOffset(self: *const Shape) usize {
        return 12 * @as(usize, self.dims);
    }

    fn sidecarOffset(self: *const Shape, n: usize) usize {
        return self.planesOffset() + 8 * @as(usize, self.planes) * n * self.words();
    }

    fn xNormOffset(self: *const Shape, n: usize) usize {
        return self.sidecarOffset(n) + n * @as(usize, self.row_sidecar_bytes);
    }
};

fn checkBlocks(s: *const Shape) Error!void {
    if (s.block_count < 1 or s.block_count > max_blocks) return error.InvalidField;
    var sum: u64 = 0;
    for (s.block_sizes[0..s.block_count]) |b| {
        if (b < 1 or b > max_dims) return error.InvalidField;
        sum += b;
    }
    if (sum != s.dims) return error.InvalidField;
    if (s.layout == .mixed and s.block_count != 1) return error.InvalidField;
}

/// Validates planes and the level table and fills the per-level derived fields.
fn checkLevels(s: *Shape) Error!void {
    if (s.planes < 1 or s.planes > max_planes) return error.PlanesOutOfRange;
    if (s.level_count < 1 or s.level_count > max_levels) return error.InvalidLevel;
    var prev: ?Level = null;
    var row_off: u32 = 0;
    for (0..s.level_count) |li| {
        const l = s.levels[li];
        if (l.planes < 1 or l.planes > s.planes) return error.PlanesOutOfRange;
        if (l.prefix < 1 or l.prefix > s.dims) return error.InvalidLevel;
        if (prev) |p| {
            if (l.prefix < p.prefix or (l.prefix == p.prefix and l.planes <= p.planes)) return error.InvalidLevel;
        }
        prev = l;
        var start: u64 = 0;
        var nb: u16 = 0;
        var boundary = false;
        for (s.block_sizes[0..s.block_count]) |bs| {
            if (start >= l.prefix) break;
            nb += 1;
            start += bs;
            if (start == l.prefix) boundary = true;
        }
        if (s.layout == .nested and !boundary) return error.InvalidLevel;
        s.level_blocks[li] = nb;
        s.level_row_offset[li] = row_off;
        row_off += 8 * @as(u32, nb) + 8;
    }
    s.row_sidecar_bytes = row_off;
}

fn emptyShape() Shape {
    return .{
        .metric = .dot,
        .dims = 0,
        .row_count = 0,
        .part_count = 0,
        .layout = .mixed,
        .block_count = 0,
        .block_sizes = [_]u32{0} ** max_blocks,
        .planes = 0,
        .level_count = 0,
        .levels = [_]Level{.{ .prefix = 0, .planes = 0 }} ** max_levels,
        .level_blocks = [_]u16{0} ** max_levels,
        .level_row_offset = [_]u32{0} ** max_levels,
        .row_sidecar_bytes = 0,
    };
}

// ---- input --------------------------------------------------------------------------------

/// Raw truth rows: the part directory (contiguous, ascending) and row-major row slices.
pub const Slices = struct {
    parts: []const q8.PartRange,
    vectors: []const []const f32,
};

pub const Rows = union(enum) {
    slices: Slices,
    segment: *const ts.Segment,
};

/// What to build. `planes` and `levels` are the definition's (definition2.zig `Bits.planes`,
/// `Bits.levels[0..level_count]`); the layout and blocks are the rotation's. The part rows come
/// from the truth (a segment's directory, or the caller's ranges for raw rows); the C-Q8 blob
/// holds only the part count and the row count, which are checked.
pub const Input = struct {
    truth_digest: Digest,
    rows: Rows,
    q8: *const q8.Blob,
    rotation: *const rot.Rotation,
    planes: u8,
    levels: []const Level,
};

fn partRange(input: *const Input, p: usize) q8.PartRange {
    return switch (input.rows) {
        .slices => |s| s.parts[p],
        .segment => |seg| blk: {
            const e = seg.partAt(p);
            break :blk .{ .first_row = e.first_row, .row_count = e.row_count };
        },
    };
}

/// The f32 row r (borrowed for slices; copied into `scratch` for a segment).
fn rowF32(input: *const Input, r: usize, scratch: []f32) []const f32 {
    return switch (input.rows) {
        .slices => |s| s.vectors[r],
        .segment => |seg| seg.readRowVector(r, scratch),
    };
}

/// Checks the inputs against each other and returns the blob shape.
pub fn plan(input: *const Input) Error!Shape {
    const qb = input.q8;
    const r = input.rotation;
    if (!std.mem.eql(u8, &input.truth_digest, &qb.truth_digest)) return error.WrongTruthDigest;
    if (qb.dims != r.dims) return error.DimensionMismatch;
    switch (input.rows) {
        .slices => |s| {
            if (s.parts.len != qb.part_count) return error.PartMismatch;
            if (s.vectors.len != qb.row_count) return error.PartMismatch;
            var next: u64 = 0;
            for (s.parts) |pr| {
                if (pr.first_row != next or pr.row_count == 0) return error.PartMismatch;
                next += pr.row_count;
            }
            if (next != qb.row_count) return error.PartMismatch;
            for (s.vectors) |v| if (v.len != qb.dims) return error.DimensionMismatch;
        },
        .segment => |seg| {
            if (!std.mem.eql(u8, &seg.digest, &input.truth_digest)) return error.WrongTruthDigest;
            if (seg.dims != qb.dims) return error.DimensionMismatch;
            if (seg.row_count != qb.row_count or seg.part_count != qb.part_count) return error.PartMismatch;
        },
    }
    var s = emptyShape();
    s.metric = qb.metric;
    s.dims = qb.dims;
    s.row_count = qb.row_count;
    s.part_count = qb.part_count;
    s.layout = r.layout;
    s.block_count = r.block_count;
    for (0..r.block_count) |b| s.block_sizes[b] = r.blockSize(b);
    try checkBlocks(&s);
    s.planes = input.planes;
    if (input.levels.len < 1 or input.levels.len > max_levels) return error.InvalidLevel;
    s.level_count = @intCast(input.levels.len);
    @memcpy(s.levels[0..input.levels.len], input.levels);
    try checkLevels(&s);
    _ = try totalLen(&s, input);
    return s;
}

fn totalLen(s: *const Shape, input: *const Input) Error!usize {
    var total: u64 = s.headerBytes() + digest_bytes;
    for (0..s.part_count) |p| {
        total = std.math.add(u64, total, s.partBytes(partRange(input, p).row_count)) catch return error.TooLarge;
    }
    if (total > std.math.maxInt(usize)) return error.TooLarge;
    return @intCast(total);
}

/// Exact byte length of the blob `build` writes for `input`.
pub fn encodedLen(input: *const Input) Error!usize {
    const s = try plan(input);
    return totalLen(&s, input);
}

fn workerCount(num_threads: usize) usize {
    return @min(@max(num_threads, 1), max_build_threads);
}

const Per = struct {
    xb: usize,
    yb: usize,
    c64: usize,
    yrow: usize,
    o32: usize,
    u32_: usize,
    codes: usize,
    astat: usize,
    xnorm: usize,
    planes: usize,
    total: usize,
};

fn perWorker(s: *const Shape) Per {
    const d: usize = s.dims;
    var at: usize = 0;
    var p: Per = undefined;
    p.xb = at;
    at += batch_rows * d;
    p.yb = at;
    at += batch_rows * d;
    p.c64 = at;
    at += d;
    p.yrow = at;
    at += d;
    p.o32 = at;
    at += (d + 1) / 2;
    p.u32_ = at;
    at += (d + 1) / 2;
    p.codes = at;
    at += (d + 7) / 8;
    p.astat = at;
    at += batch_rows * 3 * @as(usize, s.block_count);
    p.xnorm = at;
    at += batch_rows;
    p.planes = at;
    at += @as(usize, s.planes) * s.words();
    p.total = at;
    return p;
}

fn sharedLen(s: *const Shape) usize {
    return 2 * @as(usize, s.part_count) + 2 * @as(usize, s.dims);
}

/// u64 elements of work area needed by build(input, ..., num_threads).
pub fn workLen(input: *const Input, num_threads: usize) Error!usize {
    const s = try plan(input);
    const per = perWorker(&s).total;
    const total = std.math.mul(usize, per, workerCount(num_threads)) catch return error.TooLarge;
    return std.math.add(usize, total, sharedLen(&s)) catch return error.TooLarge;
}

// ---- small helpers ------------------------------------------------------------------------

fn writeU16(out: []u8, at: usize, v: u16) void {
    std.mem.writeInt(u16, out[at..][0..2], v, .little);
}
fn writeU32(out: []u8, at: usize, v: u32) void {
    std.mem.writeInt(u32, out[at..][0..4], v, .little);
}
fn writeU64(out: []u8, at: usize, v: u64) void {
    std.mem.writeInt(u64, out[at..][0..8], v, .little);
}
fn writeF32(out: []u8, at: usize, v: f32) void {
    writeU32(out, at, @bitCast(v));
}
fn readU16(b: []const u8, at: usize) u16 {
    return std.mem.readInt(u16, b[at..][0..2], .little);
}
fn readU32(b: []const u8, at: usize) u32 {
    return std.mem.readInt(u32, b[at..][0..4], .little);
}
fn readU64(b: []const u8, at: usize) u64 {
    return std.mem.readInt(u64, b[at..][0..8], .little);
}
fn readF32(b: []const u8, at: usize) f32 {
    return @bitCast(readU32(b, at));
}

fn f64s(w: []u64) []f64 {
    return @as([*]f64, @ptrCast(w.ptr))[0..w.len];
}

/// a += b on the two's complement limbs (exact; both non-negative sums of squares here).
fn accAdd(a: *vea.Acc, b: vea.Acc) void {
    var carry: u1 = 0;
    for (&a.limbs, b.limbs) |*x, y| {
        const s1 = @addWithOverflow(x.*, y);
        const s2 = @addWithOverflow(s1[0], @as(u64, carry));
        x.* = s2[0];
        carry = s1[1] | s2[1];
    }
}

const f32_max: f64 = std.math.floatMax(f32);

/// acc += (o - c)^2 exactly; c = k * 2^e is exact in f32 unless |c| = 2^128 (e = 122, |k| = 64),
/// which is split as 2 * (c / 2).
fn addSquaredDiff(acc: *vea.Acc, o: f32, c: f64) Error!void {
    if (@abs(c) <= f32_max) {
        acc.addSquaredDifference(o, @floatCast(c)) catch return error.NonFinite;
        return;
    }
    const h: f32 = @floatCast(c * 0.5);
    acc.addProduct(o, o) catch return error.NonFinite;
    for (0..4) |_| acc.addProduct(o, -h) catch return error.NonFinite;
    for (0..4) |_| acc.addProduct(h, h) catch return error.NonFinite;
}

/// gamma_k = k u / (1 - k u), rounded up.
fn gammaUp(k: usize) q8.Inexact!f64 {
    const ku = @as(f64, @floatFromInt(k)) * unit_roundoff;
    return q8.divUp(ku, q8.addDown(1.0, -ku));
}

/// Rigorous lower bound of <v, R_b x_b> (module comment, item 5).
fn sLower(s_hat: f64, v2: f64, len: usize, n_b: usize, defect: f64, a_hi: f64) q8.Inexact!f64 {
    const g_len = try gammaUp(len);
    const sum_err = q8.addUp(try q8.mulUp(try q8.mulUp(2.0, g_len), s_hat), @as(f64, @floatFromInt(len)) * 0x1p-1074);
    const x_up = try q8.mulUp(try q8.sqrtUp(a_hi), 1.0 + 0x1p-52);
    const onepd = q8.addUp(1.0, defect);
    const nf: f64 = @floatFromInt(n_b);
    const e1 = try q8.mulUp(try q8.mulUp(try gammaUp(n_b), try q8.sqrtUp(try q8.mulUp(nf, onepd))), x_up);
    const e2 = nf * 0x1p-1074;
    const e3 = try q8.mulUp(try q8.mulUp(try q8.sqrtUp(onepd), unit_roundoff), x_up);
    const e_apply = q8.addUp(q8.addUp(e1, e2), e3);
    const v_err = try q8.mulUp(try q8.sqrtUp(v2), e_apply);
    return q8.addDown(q8.addDown(s_hat, -sum_err), -v_err);
}

pub const BlockStats = struct {
    kappa: f32,
    h: f32,
    /// true: the block's A_hi goes into T (marked uncovered).
    uncovered: bool,
};

/// kappa_b, h_b of one level block (module comment, item 5). Exposed for the test reference.
pub fn blockStats(a_rn: f64, a_lo: f64, a_hi: f64, s_hat: f64, v2: u64, len: usize, n_b: usize, defect: f64) Error!BlockStats {
    if (a_rn == 0) return .{ .kappa = 0, .h = 0, .uncovered = false };
    if (!(s_hat > 0)) return .{ .kappa = 0, .h = 0, .uncovered = true };
    const vf: f64 = @floatFromInt(v2);
    const s_lo = sLower(s_hat, vf, len, n_b, defect, a_hi) catch return error.OutOfRange;
    if (!(s_lo > 0)) return .{ .kappa = 0, .h = 0, .uncovered = true };
    const kappa: f32 = @floatCast(a_rn / s_hat);
    if (!std.math.isFinite(kappa) or kappa == 0) return error.OutOfRange;
    var h: f32 = 0;
    if (n_b > 1) {
        const k_up = q8.divUp(a_hi, s_lo) catch return error.OutOfRange;
        const k2 = q8.mulUp(k_up, k_up) catch return error.OutOfRange;
        const h2 = q8.addUp(q8.mulUp(k2, vf) catch return error.OutOfRange, -a_lo);
        if (h2 > 0) h = q8.f64ToF32Up(q8.sqrtUp(h2) catch return error.OutOfRange);
        if (!std.math.isFinite(h)) return error.OutOfRange;
    }
    return .{ .kappa = kappa, .h = h, .uncovered = false };
}

/// T = RU_f32(sqrtUp(t_up)).
pub fn tailUp(t_up: f64) Error!f32 {
    if (t_up == 0) return 0;
    const t = q8.f64ToF32Up(q8.sqrtUp(t_up) catch return error.OutOfRange);
    if (!std.math.isFinite(t)) return error.OutOfRange;
    return t;
}

/// m_i for one block (section 4.4 item 3); `codes[i]` = sign bit 7 | m.
fn blockCodes(y: []const f64, n_b: usize, planes: u8, codes: []u8) void {
    var t: f64 = 0;
    for (y) |v| t = t + v * v;
    const maxm: u8 = (@as(u8, 1) << @intCast(planes - 1)) - 1;
    const scale: f64 = @floatFromInt(@as(u32, 1) << @intCast(planes - 1));
    const step = (3.0 * @sqrt(t)) / (@sqrt(@as(f64, @floatFromInt(n_b))) * scale);
    const maxm_f: f64 = @floatFromInt(maxm);
    for (y, codes) |v, *c| {
        var m: u8 = 0;
        if (maxm != 0 and step > 0) {
            const q = @abs(v) / step;
            m = if (q >= maxm_f) maxm else @intFromFloat(@floor(q));
        }
        c.* = (@as(u8, @intFromBool(v < 0)) << 7) | m;
    }
}

/// v_i of level planes p from a stored code byte (sign bit 7 | m) with P planes.
inline fn levelValue(code: u8, planes: u8, p: u8) i32 {
    const m: i32 = (code & 0x7f) >> @intCast(planes - p);
    const mag = 2 * m + 1;
    return if (code & 0x80 != 0) -mag else mag;
}

// ---- build --------------------------------------------------------------------------------

const Ctx = struct {
    input: *const Input,
    shape: *const Shape,
    out: []u8,
    /// part p: byte offset of its section, end of its chunk range (cumulative).
    part_off: []const u64,
    chunk_end: []const u64,
    items: usize,
    next: std.atomic.Value(usize),
    /// (item << 8) | error code of the lowest failing item; maxInt = none.
    fail: std.atomic.Value(u64),
};

const fail_codes = [_]Error{ error.NonFinite, error.ZeroNorm, error.OutOfRange, error.DimensionMismatch };

fn failCode(e: Error) u64 {
    for (fail_codes, 0..) |f, i| if (f == e) return i;
    return 0;
}

const Worker = struct {
    xb: []f64,
    yb: []f64,
    c64: []f64,
    yrow: []f64,
    o32: []f32,
    u32_: []f32,
    codes: []u8,
    astat: []f64,
    xnorm: []f32,
    planes: []u64,
    cur_part: usize = std.math.maxInt(usize),
};

fn workerFrom(s: *const Shape, w: []u64) Worker {
    const p = perWorker(s);
    const d: usize = s.dims;
    const f = f64s(w);
    return .{
        .xb = f[p.xb..][0 .. batch_rows * d],
        .yb = f[p.yb..][0 .. batch_rows * d],
        .c64 = f[p.c64..][0..d],
        .yrow = f[p.yrow..][0..d],
        .o32 = @as([*]f32, @ptrCast(w[p.o32..].ptr))[0..d],
        .u32_ = @as([*]f32, @ptrCast(w[p.u32_..].ptr))[0..d],
        .codes = @as([*]u8, @ptrCast(w[p.codes..].ptr))[0..d],
        .astat = f[p.astat..][0 .. batch_rows * 3 * @as(usize, s.block_count)],
        .xnorm = @as([*]f32, @ptrCast(w[p.xnorm..].ptr))[0 .. 2 * batch_rows],
        .planes = w[p.planes..][0 .. @as(usize, s.planes) * s.words()],
    };
}

const V = @Vector(batch_rows, f64);
const native_le = builtin.cpu.arch.endian() == .little;

/// Y = Q X for one block over the 16 interleaved rows of a batch, each lane in the order of
/// rotation.zig `apply` (acc from +0, acc = acc + Q_ij * x'_j, j ascending).
fn applyBlockBatch(qbytes: []const u8, n: usize, xb: []const f64, yb: []f64, start: usize) void {
    var ip: usize = 0;
    if (native_le) {
        // two output coordinates per pass share the loads of x'; each lane and output keeps its
        // own accumulator and the same operation order
        while (ip + 2 <= n) : (ip += 2) {
            var acc0: V = @splat(0.0);
            var acc1: V = @splat(0.0);
            const q0: [*]align(1) const f64 = @ptrCast(qbytes[8 * ip * n ..].ptr);
            const q1: [*]align(1) const f64 = @ptrCast(qbytes[8 * (ip + 1) * n ..].ptr);
            for (0..n) |j| {
                const xv: V = xb[(start + j) * batch_rows ..][0..batch_rows].*;
                acc0 = acc0 + @as(V, @splat(q0[j])) * xv;
                acc1 = acc1 + @as(V, @splat(q1[j])) * xv;
            }
            yb[(start + ip) * batch_rows ..][0..batch_rows].* = acc0;
            yb[(start + ip + 1) * batch_rows ..][0..batch_rows].* = acc1;
        }
    }
    for (ip..n) |i| {
        var acc: V = @splat(0.0);
        const row = qbytes[8 * i * n ..][0 .. 8 * n];
        if (native_le) {
            const q: [*]align(1) const f64 = @ptrCast(row.ptr);
            for (0..n) |j| {
                const xv: V = xb[(start + j) * batch_rows ..][0..batch_rows].*;
                acc = acc + @as(V, @splat(q[j])) * xv;
            }
        } else {
            for (0..n) |j| {
                const qj: f64 = @bitCast(readU64(row, 8 * j));
                const xv: V = xb[(start + j) * batch_rows ..][0..batch_rows].*;
                acc = acc + @as(V, @splat(qj)) * xv;
            }
        }
        yb[(start + i) * batch_rows ..][0..batch_rows].* = acc;
    }
}

fn findPart(ctx: *const Ctx, item: usize) usize {
    var lo: usize = 0;
    var hi: usize = ctx.chunk_end.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (ctx.chunk_end[mid] > item) hi = mid else lo = mid + 1;
    }
    return lo;
}

fn runItem(ctx: *const Ctx, item: usize, w: *Worker) Error!void {
    const input = ctx.input;
    const s = ctx.shape;
    const r = input.rotation;
    const d: usize = s.dims;
    const p = findPart(ctx, item);
    const pr = partRange(input, p);
    const n: usize = pr.row_count;
    const chunk_start: usize = if (p == 0) 0 else @intCast(ctx.chunk_end[p - 1]);
    const lr0 = (item - chunk_start) * batch_rows;
    const cnt = @min(batch_rows, n - lr0);
    const base: usize = @intCast(ctx.part_off[p]);
    const bc: usize = s.block_count;

    if (w.cur_part != p) {
        const scale = q8.pow2(input.q8.partExponent(p));
        for (0..d) |i| {
            const k: i32 = @bitCast(readU32(ctx.out, base + 4 * i));
            w.c64[i] = @as(f64, @floatFromInt(k)) * scale;
        }
        w.cur_part = p;
    }

    // Exact block norms, x64, interleaved permuted input.
    for (0..batch_rows) |l| {
        if (l >= cnt) {
            for (0..d) |i| w.xb[i * batch_rows + l] = 0;
            continue;
        }
        const row = pr.first_row + lr0 + l;
        var o = rowF32(input, row, w.o32);
        if (o.len != d) return error.DimensionMismatch;
        if (s.metric == .cosine) {
            q8.normalizeRow(o, w.u32_) catch |e| return switch (e) {
                error.ZeroNorm => error.ZeroNorm,
                else => error.NonFinite,
            };
            o = w.u32_;
        }
        var row_acc: vea.Acc = .{};
        var at: usize = 0;
        for (0..bc) |b| {
            const nb: usize = s.block_sizes[b];
            var acc: vea.Acc = .{};
            for (at..at + nb) |i| {
                const src = r.perm(i);
                try addSquaredDiff(&acc, o[src], w.c64[src]);
                w.xb[i * batch_rows + l] = @as(f64, o[src]) - w.c64[src];
            }
            const st = w.astat[(l * bc + b) * 3 ..][0..3];
            st[0] = acc.label();
            st[1] = q8.roundAccToF64Down(acc);
            st[2] = q8.roundAccToF64Up(acc);
            if (s.metric == .squared_l2) accAdd(&row_acc, acc);
            at += nb;
        }
        if (s.metric == .squared_l2) {
            const lo = q8.f64ToF32Down(q8.roundAccToF64Down(row_acc));
            const hi = q8.f64ToF32Up(q8.roundAccToF64Up(row_acc));
            if (!std.math.isFinite(hi)) return error.OutOfRange;
            w.xnorm[2 * l] = lo;
            w.xnorm[2 * l + 1] = hi;
        }
    }

    // Rotate the batch.
    {
        var start: usize = 0;
        for (0..bc) |b| {
            const nb: usize = s.block_sizes[b];
            applyBlockBatch(r.blockMatrixBytes(b), nb, w.xb, w.yb, start);
            start += nb;
        }
    }

    // Per row: planes, levels, x_norm2.
    const words = s.words();
    const planes: usize = s.planes;
    const plane_off = base + s.planesOffset();
    const side_off = base + s.sidecarOffset(n);
    const xn_off = base + s.xNormOffset(n);
    for (0..cnt) |l| {
        const lr = lr0 + l;
        for (0..d) |i| w.yrow[i] = w.yb[i * batch_rows + l];
        var at: usize = 0;
        for (0..bc) |b| {
            const nb: usize = s.block_sizes[b];
            blockCodes(w.yrow[at .. at + nb], nb, s.planes, w.codes[at .. at + nb]);
            at += nb;
        }
        @memset(w.planes, 0);
        for (0..d) |i| {
            const c = w.codes[i];
            const bit = @as(u64, 1) << @intCast(i % 64);
            const wi = i / 64;
            if (c & 0x80 != 0) w.planes[wi] |= bit;
            for (1..planes) |j| {
                if ((c >> @intCast(planes - 1 - j)) & 1 != 0) w.planes[j * words + wi] |= bit;
            }
        }
        for (0..planes) |j| {
            for (0..words) |wi| writeU64(ctx.out, plane_off + ((j * n + lr) * words + wi) * 8, w.planes[j * words + wi]);
        }
        for (0..s.level_count) |li| {
            const lv = s.levels[li];
            const prefix: usize = lv.prefix;
            const rec = side_off + n * @as(usize, s.level_row_offset[li]) + lr * s.levelStride(li);
            var sumv: i64 = 0;
            var t_up: f64 = 0;
            var start: usize = 0;
            for (0..bc) |b| {
                const nb: usize = s.block_sizes[b];
                const st = w.astat[(l * bc + b) * 3 ..][0..3];
                if (b < s.level_blocks[li]) {
                    const end = @min(start + nb, prefix);
                    var s_hat: f64 = 0;
                    var v2: u64 = 0;
                    for (start..end) |i| {
                        const v = levelValue(w.codes[i], s.planes, lv.planes);
                        s_hat = s_hat + @as(f64, @floatFromInt(v)) * w.yrow[i];
                        v2 += @intCast(v * v);
                        sumv += v;
                    }
                    const bs = try blockStats(st[0], st[1], st[2], s_hat, v2, end - start, nb, r.defect(b));
                    if (bs.uncovered) t_up = q8.addUp(t_up, st[2]);
                    writeF32(ctx.out, rec + 8 * b, bs.kappa);
                    writeF32(ctx.out, rec + 8 * b + 4, bs.h);
                } else {
                    t_up = q8.addUp(t_up, st[2]);
                }
                start += nb;
            }
            const nbl: usize = s.level_blocks[li];
            writeF32(ctx.out, rec + 8 * nbl, try tailUp(t_up));
            writeU32(ctx.out, rec + 8 * nbl + 4, @bitCast(@as(i32, @intCast(sumv))));
        }
        if (s.metric == .squared_l2) {
            writeF32(ctx.out, xn_off + 8 * lr, w.xnorm[2 * l]);
            writeF32(ctx.out, xn_off + 8 * lr + 4, w.xnorm[2 * l + 1]);
        }
    }
}

fn workerRun(ctx: *Ctx, w_area: []u64) void {
    var w = workerFrom(ctx.shape, w_area);
    while (true) {
        const item = ctx.next.fetchAdd(1, .monotonic);
        if (item >= ctx.items) break;
        if ((ctx.fail.load(.monotonic) >> 8) < item) break;
        runItem(ctx, item, &w) catch |e| {
            _ = ctx.fail.fetchMin((@as(u64, item) << 8) | failCode(e), .monotonic);
            return;
        };
    }
}

fn writeHeader(out: []u8, s: *const Shape, truth: Digest, rotation: Digest, q8d: Digest, part_rows: anytype) usize {
    var at: usize = 0;
    out[at] = @intCast(domain.len);
    at += 1;
    @memcpy(out[at..][0..domain.len], domain);
    at += domain.len;
    out[at] = alg_sha256;
    at += 1;
    for ([_]Digest{ truth, rotation, q8d }) |dg| {
        @memcpy(out[at..][0..digest_bytes], &dg);
        at += digest_bytes;
    }
    out[at] = @intFromEnum(s.metric);
    at += 1;
    writeU32(out, at, s.dims);
    writeU32(out, at + 4, s.row_count);
    writeU32(out, at + 8, s.part_count);
    at += 12;
    out[at] = @intFromEnum(s.layout);
    writeU16(out, at + 1, s.block_count);
    at += 3;
    for (s.block_sizes[0..s.block_count]) |b| {
        writeU32(out, at, b);
        at += 4;
    }
    out[at] = s.planes;
    out[at + 1] = s.level_count;
    at += 2;
    for (s.levels[0..s.level_count]) |l| {
        writeU32(out, at, l.prefix);
        out[at + 4] = l.planes;
        at += 5;
    }
    for (0..s.part_count) |p| {
        writeU32(out, at, part_rows.rows(p));
        at += 4;
    }
    return at;
}

fn writeDigest(out: []u8) void {
    const body = out.len - digest_bytes;
    out[body] = alg_sha256;
    Sha256.hash(out[0..body], out[body + 1 ..][0..32], .{});
}

const InputRows = struct {
    input: *const Input,
    fn rows(self: InputRows, p: usize) u32 {
        return partRange(self.input, p).row_count;
    }
};

/// Builds C-BITS into `out` (at least encodedLen bytes) using `work` (at least workLen u64) and
/// up to `num_threads` threads (0 counts as 1). The bytes do not depend on `num_threads`.
/// On error no blob is returned and the contents of `out` are unspecified.
pub fn build(input: *const Input, out: []u8, work: []u64, num_threads: usize) Error![]u8 {
    const s = try plan(input);
    const len = try totalLen(&s, input);
    if (out.len < len) return error.Truncated;
    const workers_max = workerCount(num_threads);
    const per = perWorker(&s).total;
    if (work.len < sharedLen(&s) + per * workers_max) return error.WorkTooSmall;
    const dst = out[0..len];
    const d: usize = s.dims;
    const pc: usize = s.part_count;

    const part_off = work[0..pc];
    const chunk_end = work[pc .. 2 * pc];
    const sums: []i64 = @as([*]i64, @ptrCast(work[2 * pc ..].ptr))[0..d];
    const cvec = f64s(work[2 * pc + d ..][0..d]);
    const rc = f64s(work[2 * pc ..][0..d]); // reuses `sums` after the centre is written

    var at = writeHeader(dst, &s, input.truth_digest, input.rotation.digest().*, input.q8.digest, InputRows{ .input = input });
    var chunks: u64 = 0;
    for (0..pc) |p| {
        const pr = partRange(input, p);
        part_off[p] = at;
        chunks += (pr.row_count + batch_rows - 1) / batch_rows;
        chunk_end[p] = chunks;
        @memset(sums, 0);
        for (pr.first_row..pr.first_row + pr.row_count) |row| {
            for (input.q8.rowCodes(row), sums) |t, *acc| acc.* += t;
        }
        const scale = q8.pow2(input.q8.partExponent(p));
        for (0..d) |i| {
            const k = gb.divRoundHalfEven(sums[i], pr.row_count);
            writeU32(dst, at + 4 * i, @bitCast(@as(i32, @intCast(k))));
            cvec[i] = @as(f64, @floatFromInt(k)) * scale;
        }
        rot.apply(input.rotation, cvec, rc) catch return error.DimensionMismatch;
        for (0..d) |i| writeU64(dst, at + 4 * d + 8 * i, @bitCast(rc[i]));
        at += @intCast(s.partBytes(pr.row_count));
    }
    std.debug.assert(at + digest_bytes == len);

    var ctx: Ctx = .{
        .input = input,
        .shape = &s,
        .out = dst,
        .part_off = part_off,
        .chunk_end = chunk_end,
        .items = @intCast(chunks),
        .next = std.atomic.Value(usize).init(0),
        .fail = std.atomic.Value(u64).init(std.math.maxInt(u64)),
    };
    const workers = @min(workers_max, @max(ctx.items, 1));
    const wbase = work[sharedLen(&s)..];
    var threads: [max_build_threads - 1]std.Thread = undefined;
    var spawned: usize = 0;
    var spawn_err = false;
    while (spawned + 1 < workers) : (spawned += 1) {
        threads[spawned] = std.Thread.spawn(.{}, workerRun, .{ &ctx, wbase[(spawned + 1) * per ..][0..per] }) catch {
            spawn_err = true;
            break;
        };
    }
    workerRun(&ctx, wbase[0..per]);
    for (threads[0..spawned]) |t| t.join();
    if (spawn_err) return error.ThreadSpawnFailed;
    const f = ctx.fail.load(.acquire);
    if (f != std.math.maxInt(u64)) return fail_codes[@intCast(f & 0xff)];
    writeDigest(dst);
    return dst;
}

// ---- decode -------------------------------------------------------------------------------

/// Digests a decoded blob must name; null = not checked.
pub const Expect = struct {
    truth_digest: ?Digest = null,
    rotation_digest: ?Digest = null,
    q8_digest: ?Digest = null,
};

/// The digests of the C-Q8 and C-ROT blobs a C-BITS blob is built from.
pub fn bindingOf(qb: *const q8.Blob, r: *const rot.Rotation) Expect {
    return .{ .truth_digest = qb.truth_digest, .rotation_digest = r.digest().*, .q8_digest = qb.digest };
}

/// One part of a decoded blob (a checked view; offsets only).
pub const Part = struct {
    bytes: []const u8,
    shape: *const Shape,
    index: u32,
    first_row: u32,
    row_count: u32,
    offset: usize,

    pub fn centre(self: Part, i: usize) i32 {
        return @bitCast(readU32(self.bytes, self.offset + 4 * i));
    }

    pub fn rotatedCentre(self: Part, i: usize) f64 {
        return @bitCast(readU64(self.bytes, self.offset + 4 * @as(usize, self.shape.dims) + 8 * i));
    }

    /// Word w of plane `plane` of local row `row`.
    pub fn planeWord(self: Part, plane: usize, row: usize, w: usize) u64 {
        const words = self.shape.words();
        return readU64(self.bytes, self.offset + self.shape.planesOffset() + ((plane * self.row_count + row) * words + w) * 8);
    }

    fn levelRecord(self: Part, level: usize, row: usize) usize {
        const s = self.shape;
        return self.offset + s.sidecarOffset(self.row_count) + self.row_count * @as(usize, s.level_row_offset[level]) + row * s.levelStride(level);
    }

    /// kappa_b of block `block` (< level_blocks[level]) at (local row, level).
    pub fn kappa(self: Part, level: usize, row: usize, block: usize) f32 {
        return readF32(self.bytes, self.levelRecord(level, row) + 8 * block);
    }

    pub fn h(self: Part, level: usize, row: usize, block: usize) f32 {
        return readF32(self.bytes, self.levelRecord(level, row) + 8 * block + 4);
    }

    pub fn tail(self: Part, level: usize, row: usize) f32 {
        return readF32(self.bytes, self.levelRecord(level, row) + 8 * @as(usize, self.shape.level_blocks[level]));
    }

    pub fn sumV(self: Part, level: usize, row: usize) i32 {
        return @bitCast(readU32(self.bytes, self.levelRecord(level, row) + 8 * @as(usize, self.shape.level_blocks[level]) + 4));
    }

    /// x_norm2_lo, x_norm2_hi (squared_l2 only).
    pub fn xNorm2(self: Part, row: usize) [2]f32 {
        std.debug.assert(self.shape.metric == .squared_l2);
        const at = self.offset + self.shape.xNormOffset(self.row_count) + 8 * row;
        return .{ readF32(self.bytes, at), readF32(self.bytes, at + 4) };
    }

    /// Stored code byte (sign bit 7 | m) of rotated coordinate i of local row `row`.
    pub fn code(self: Part, row: usize, i: usize) u8 {
        const planes: usize = self.shape.planes;
        const bit: u6 = @intCast(i % 64);
        const wi = i / 64;
        var c: u8 = @intCast((self.planeWord(0, row, wi) >> bit) & 1);
        c <<= 7;
        for (1..planes) |j| {
            if ((self.planeWord(j, row, wi) >> bit) & 1 != 0) c |= @as(u8, 1) << @intCast(planes - 1 - j);
        }
        return c;
    }

    /// The level code v of (local row, level) read from the stored planes (section 4.4 item 4):
    /// out[i] = sign_i * (2 * m_i^(p) + 1) for i < prefix, 0 elsewhere; out.len = dims.
    pub fn levelCode(self: Part, row: usize, level: usize, out: []i8) Error!void {
        const s = self.shape;
        if (out.len != s.dims) return error.DimensionMismatch;
        if (level >= s.level_count or row >= self.row_count) return error.InvalidField;
        const lv = s.levels[level];
        for (out, 0..) |*o, i| {
            o.* = if (i < lv.prefix) @intCast(levelValue(self.code(row, i), s.planes, lv.planes)) else 0;
        }
    }

    /// sum_{i < prefix} v_i from the planes by popcount.
    fn planeSum(self: Part, row: usize, level: usize) i64 {
        const s = self.shape;
        const lv = s.levels[level];
        const prefix: usize = lv.prefix;
        const words = s.words();
        const p: usize = lv.planes;
        // sum v = sum (2 m^(p) + 1) - 2 * sum_{neg} (2 m^(p) + 1); m^(p) = sum_{j=1}^{p-1} b_j 2^(p-1-j).
        var total: i64 = @intCast(prefix);
        var neg_count: i64 = 0;
        for (0..words) |wi| {
            const lo = wi * 64;
            if (lo >= prefix) break;
            const mask: u64 = if (prefix - lo >= 64) ~@as(u64, 0) else (@as(u64, 1) << @intCast(prefix - lo)) - 1;
            const sign = self.planeWord(0, row, wi) & mask;
            neg_count += @popCount(sign);
            for (1..p) |j| {
                const pw = self.planeWord(j, row, wi) & mask;
                const wgt: i64 = @as(i64, 2) << @intCast(p - 1 - j);
                total += wgt * @as(i64, @popCount(pw));
                total -= 2 * wgt * @as(i64, @popCount(pw & sign));
            }
        }
        return total - 2 * neg_count;
    }
};

/// A decoded C-BITS blob: a checked view over the caller's bytes (no copy).
pub const Blob = struct {
    bytes: []const u8,
    shape: Shape,
    truth_digest: Digest,
    rotation_digest: Digest,
    q8_digest: Digest,
    part_dir_offset: usize,
    body_offset: usize,

    pub fn digest(self: *const Blob) *const Digest {
        return self.bytes[self.bytes.len - digest_bytes ..][0..digest_bytes];
    }

    pub fn partRows(self: *const Blob, p: usize) u32 {
        return readU32(self.bytes, self.part_dir_offset + 4 * p);
    }

    /// Part p (O(p) to locate).
    pub fn part(self: *const Blob, p: usize) Part {
        std.debug.assert(p < self.shape.part_count);
        var off = self.body_offset;
        var first: u32 = 0;
        for (0..p) |q| {
            const n = self.partRows(q);
            off += @intCast(self.shape.partBytes(n));
            first += n;
        }
        return .{ .bytes = self.bytes, .shape = &self.shape, .index = @intCast(p), .first_row = first, .row_count = self.partRows(p), .offset = off };
    }

    pub const RowRef = struct { part: Part, row: u32 };

    /// The part and local row of global row `row`.
    pub fn locate(self: *const Blob, row: usize) Error!RowRef {
        if (row >= self.shape.row_count) return error.InvalidField;
        var off = self.body_offset;
        var first: usize = 0;
        for (0..self.shape.part_count) |p| {
            const n: usize = self.partRows(p);
            if (row < first + n) {
                return .{ .part = .{ .bytes = self.bytes, .shape = &self.shape, .index = @intCast(p), .first_row = @intCast(first), .row_count = @intCast(n), .offset = off }, .row = @intCast(row - first) };
            }
            off += @intCast(self.shape.partBytes(n));
            first += n;
        }
        unreachable;
    }

    /// The level code of (global row, level) from the stored planes; out.len = dims.
    pub fn levelCode(self: *const Blob, row: usize, level: usize, out: []i8) Error!void {
        const ref = try self.locate(row);
        return ref.part.levelCode(ref.row, level, out);
    }

    /// Writes the blob again from its decoded fields (round-trip check).
    pub fn reencode(self: *const Blob, out: []u8) Error![]u8 {
        const s = &self.shape;
        var total: u64 = s.headerBytes() + digest_bytes;
        for (0..s.part_count) |p| total += s.partBytes(self.partRows(p));
        if (out.len < total) return error.Truncated;
        const dst = out[0..@intCast(total)];
        const BlobRows = struct {
            b: *const Blob,
            fn rows(x: @This(), p: usize) u32 {
                return x.b.partRows(p);
            }
        };
        var at = writeHeader(dst, s, self.truth_digest, self.rotation_digest, self.q8_digest, BlobRows{ .b = self });
        const d: usize = s.dims;
        const words = s.words();
        for (0..s.part_count) |p| {
            const pt = self.part(p);
            std.debug.assert(pt.offset == at);
            const n: usize = pt.row_count;
            for (0..d) |i| writeU32(dst, at + 4 * i, @bitCast(pt.centre(i)));
            for (0..d) |i| writeU64(dst, at + 4 * d + 8 * i, @bitCast(pt.rotatedCentre(i)));
            for (0..s.planes) |j| {
                for (0..n) |r| {
                    for (0..words) |wi| writeU64(dst, at + s.planesOffset() + ((j * n + r) * words + wi) * 8, pt.planeWord(j, r, wi));
                }
            }
            for (0..s.level_count) |li| {
                for (0..n) |r| {
                    const rec = at + s.sidecarOffset(n) + n * @as(usize, s.level_row_offset[li]) + r * s.levelStride(li);
                    const nb: usize = s.level_blocks[li];
                    for (0..nb) |b| {
                        writeF32(dst, rec + 8 * b, pt.kappa(li, r, b));
                        writeF32(dst, rec + 8 * b + 4, pt.h(li, r, b));
                    }
                    writeF32(dst, rec + 8 * nb, pt.tail(li, r));
                    writeU32(dst, rec + 8 * nb + 4, @bitCast(pt.sumV(li, r)));
                }
            }
            if (s.metric == .squared_l2) {
                for (0..n) |r| {
                    const xn = pt.xNorm2(r);
                    writeF32(dst, at + s.xNormOffset(n) + 8 * r, xn[0]);
                    writeF32(dst, at + s.xNormOffset(n) + 8 * r + 4, xn[1]);
                }
            }
            at += @intCast(s.partBytes(n));
        }
        writeDigest(dst);
        return dst;
    }
};

/// Finite with the sign bit clear (+0 allowed).
fn validStat(bits: u32) bool {
    return (bits >> 31) == 0 and (bits & 0x7f80_0000) != 0x7f80_0000;
}

/// Strict decode. Order of refusal: framing (Truncated, WrongDomain, WrongAlg), digest alg bytes
/// (WrongAlg), header codes and fields (UnknownCode, InvalidField, PlanesOutOfRange,
/// InvalidLevel), part directory (InvalidField), exact length (Truncated, TrailingByte), trailing
/// digest (WrongAlg, BadDigest), expected digests (WrongTruthDigest, WrongRotationDigest,
/// WrongQ8Digest), then per part: centre (InvalidCentre), rotated centre (NonFinite), padding
/// (NonZeroPadding), sidecar (NonFinite, InvalidStat, SumMismatch), x_norm2 (NonFinite, InvalidStat).
pub fn decode(bytes: []const u8, expect: Expect) Error!Blob {
    if (bytes.len < framing_bytes) return error.Truncated;
    if (bytes[0] != domain.len or !std.mem.eql(u8, bytes[1..][0..domain.len], domain)) return error.WrongDomain;
    if (bytes[framing_bytes - 1] != alg_sha256) return error.WrongAlg;
    if (bytes.len < fixed_header_bytes) return error.Truncated;
    var b: Blob = undefined;
    b.bytes = bytes;
    var at: usize = framing_bytes;
    for ([_]*Digest{ &b.truth_digest, &b.rotation_digest, &b.q8_digest }) |dg| {
        dg.* = bytes[at..][0..digest_bytes].*;
        if (dg[0] != alg_sha256) return error.WrongAlg;
        at += digest_bytes;
    }
    var s = emptyShape();
    s.metric = switch (bytes[at]) {
        0 => .dot,
        1 => .cosine,
        2 => .squared_l2,
        else => return error.UnknownCode,
    };
    s.dims = readU32(bytes, at + 1);
    s.row_count = readU32(bytes, at + 5);
    s.part_count = readU32(bytes, at + 9);
    at += 13;
    if (s.dims < 1 or s.dims > max_dims) return error.InvalidField;
    if (s.row_count < 1) return error.InvalidField;
    if (s.part_count < 1 or s.part_count > s.row_count) return error.InvalidField;
    s.layout = switch (bytes[at]) {
        1 => .mixed,
        2 => .nested,
        else => return error.UnknownCode,
    };
    s.block_count = readU16(bytes, at + 1);
    at += 3;
    if (s.block_count < 1 or s.block_count > max_blocks) return error.InvalidField;
    if (bytes.len < at + 4 * @as(usize, s.block_count) + 2) return error.Truncated;
    for (0..s.block_count) |i| s.block_sizes[i] = readU32(bytes, at + 4 * i);
    at += 4 * @as(usize, s.block_count);
    try checkBlocks(&s);
    s.planes = bytes[at];
    s.level_count = bytes[at + 1];
    at += 2;
    if (s.planes < 1 or s.planes > max_planes) return error.PlanesOutOfRange;
    if (s.level_count < 1 or s.level_count > max_levels) return error.InvalidLevel;
    if (bytes.len < at + 5 * @as(usize, s.level_count)) return error.Truncated;
    for (0..s.level_count) |i| s.levels[i] = .{ .prefix = readU32(bytes, at + 5 * i), .planes = bytes[at + 5 * i + 4] };
    at += 5 * @as(usize, s.level_count);
    try checkLevels(&s);
    b.part_dir_offset = at;
    if ((bytes.len - at) / 4 < s.part_count) return error.Truncated;
    var total: u64 = s.headerBytes() + digest_bytes;
    var rows: u64 = 0;
    for (0..s.part_count) |p| {
        const n = readU32(bytes, at + 4 * p);
        if (n < 1) return error.InvalidField;
        rows += n;
        total += s.partBytes(n);
    }
    if (rows != s.row_count) return error.InvalidField;
    at += 4 * @as(usize, s.part_count);
    b.body_offset = at;
    if (bytes.len < total) return error.Truncated;
    if (bytes.len > total) return error.TrailingByte;
    const body = bytes.len - digest_bytes;
    if (bytes[body] != alg_sha256) return error.WrongAlg;
    var h: [32]u8 = undefined;
    Sha256.hash(bytes[0..body], &h, .{});
    if (!std.mem.eql(u8, &h, bytes[body + 1 ..][0..32])) return error.BadDigest;
    if (expect.truth_digest) |e| if (!std.mem.eql(u8, &e, &b.truth_digest)) return error.WrongTruthDigest;
    if (expect.rotation_digest) |e| if (!std.mem.eql(u8, &e, &b.rotation_digest)) return error.WrongRotationDigest;
    if (expect.q8_digest) |e| if (!std.mem.eql(u8, &e, &b.q8_digest)) return error.WrongQ8Digest;
    b.shape = s;
    try checkBody(&b);
    return b;
}

fn checkBody(b: *const Blob) Error!void {
    const s = &b.shape;
    const d: usize = s.dims;
    const words = s.words();
    const pad_mask: u64 = if (d % 64 == 0) 0 else ~((@as(u64, 1) << @intCast(d % 64)) - 1);
    for (0..s.part_count) |p| {
        const pt = b.part(p);
        const n: usize = pt.row_count;
        for (0..d) |i| {
            const k = pt.centre(i);
            if (k < -centre_max or k > centre_max) return error.InvalidCentre;
        }
        for (0..d) |i| if (!std.math.isFinite(pt.rotatedCentre(i))) return error.NonFinite;
        if (pad_mask != 0) {
            for (0..s.planes) |j| {
                for (0..n) |r| {
                    if (pt.planeWord(j, r, words - 1) & pad_mask != 0) return error.NonZeroPadding;
                }
            }
        }
        for (0..s.level_count) |li| {
            for (0..n) |r| {
                const rec = pt.levelRecord(li, r);
                const nb: usize = s.level_blocks[li];
                for (0..nb) |blk| {
                    const kb = readU32(b.bytes, rec + 8 * blk);
                    const hb = readU32(b.bytes, rec + 8 * blk + 4);
                    if ((kb & 0x7f80_0000) == 0x7f80_0000 or (hb & 0x7f80_0000) == 0x7f80_0000) return error.NonFinite;
                    if (!validStat(kb) or !validStat(hb)) return error.InvalidStat;
                    if (kb == 0 and hb != 0) return error.InvalidStat;
                }
                const tb = readU32(b.bytes, rec + 8 * nb);
                if ((tb & 0x7f80_0000) == 0x7f80_0000) return error.NonFinite;
                if (!validStat(tb)) return error.InvalidStat;
                if (pt.planeSum(r, li) != pt.sumV(li, r)) return error.SumMismatch;
            }
        }
        if (s.metric == .squared_l2) {
            for (0..n) |r| {
                const at = pt.offset + s.xNormOffset(n) + 8 * r;
                const lo = readU32(b.bytes, at);
                const hi = readU32(b.bytes, at + 4);
                if ((lo & 0x7f80_0000) == 0x7f80_0000 or (hi & 0x7f80_0000) == 0x7f80_0000) return error.NonFinite;
                if (!validStat(lo) or !validStat(hi)) return error.InvalidStat;
                if (@as(f32, @bitCast(lo)) > @as(f32, @bitCast(hi))) return error.InvalidStat;
            }
        }
    }
}
