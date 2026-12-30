//! Canopy CV-10: the seeded rotation R = (Haar blocks) o (permutation) and its blob codec
//! `rural.canopy.vector-rotation/1` (C-ROT; master spec chapter 21 sections 4.3, 4.4 item 2,
//! 4.5 items 3-5, 4.6 items 3, 5, 6, 5.4; RF-180, RF-181, RF-194;
//! design note CANOPY-B F2, F4). This file is the scalar
//! reference: the operation lists below are the definition (section 4.5 item 4). Every float step
//! is one IEEE binary64 operation in round-to-nearest (+, -, *, /, @sqrt); no fused multiply-add,
//! no library transcendental. The directed (rounded-up) steps of the defect bound are the exact
//! helpers of q8.zig (addUp :192, addDown :204, mulUp :243, sqrtUp :267, divUp :351).
//! Pure: caller buffers, no IO, no allocation (threads only in buildParallel).
//!
//! Layouts (section 4.4 item 2; definition2.zig:21-24 `Bits.block_sizes`):
//!   mixed                   one block over all dims, identity permutation.
//!   nested, declared sizes  blocks at the declared boundaries (sum = dims), identity permutation.
//!   nested, no sizes        equal 1,024-dim blocks (definition2.zig `default_block_dims`) under the
//!                           seeded permutation; when dims is not a multiple of 1,024 the last
//!                           block holds the remainder (dims - 1,024 * (count - 1)).
//! Permutation (section 4.6 item 5): identity, or Fisher-Yates from stream purpose 2 (context
//!   empty): perm[i] = i; for i = dims - 1 down to 1: bound = i + 1, t = (0 -% bound) % bound,
//!   draw words w until w >= t, j = w % bound, swap perm[i], perm[j]. Rotated-input coordinate i
//!   reads source coordinate perm[i].
//! Block b of size n (section 4.6 items 3, 5): Gaussian n x n matrix A from stream purpose 1,
//!   context le32 b, filled row-major (prng.fillGaussian order); unblocked Householder QR,
//!   columns k = 0..n-2:
//!     ss = 0; ss = ss + A_ik * A_ik for i = k..n-1; sigma = sqrt(ss); sigma = 0: skip step k.
//!     alpha = -sigma if A_kk >= 0 else sigma; v = (A_kk - alpha, A_(k+1)k, ..., A_(n-1)k);
//!     vv = 0; vv = vv + v_i * v_i (i ascending);
//!     for j = k+1..n-1: d = 0; d = d + v_i * A_ij (i ascending); tau = (2.0 * d) / vv;
//!                       A_ij = A_ij - tau * v_i (i ascending); R_kk = alpha.
//!   R_(n-1)(n-1) = A_(n-1)(n-1) after the last step; a skipped step k keeps R_kk = A_kk (= +-0).
//!   Q = H_0 H_1 ... H_(n-2): start from the identity and apply H_(n-2) first, H_0 last, each from
//!   the left to columns j = k..n-1 with the same d, tau, update list as above.
//!   Mezzadri signs: column j of Q is negated iff R_jj < 0 (R_jj = +-0 keeps it, F2: det(Q) = +-1,
//!   never forced to +1). n = 1: no step, Q = sign(A_00) = +-1, no division.
//! orth_defect_up (section 4.6 item 6): see `orthDefectUp`.
//! Apply (section 4.6 item 5): x'_i = x[perm[i]]; per block y_i = sum_j Q_ij * x'_j, accumulator
//!   starting at +0, j ascending (`apply`, `applyF32`).
//!
//! C-ROT blob, integers little-endian, floats as IEEE-754 le64 bit patterns (section 5.4):
//!   u8 len(domain) = 30 || domain || u8 alg_id (1 = SHA-256)              32 B
//!   le64 seed (!= 0) || u8 layout (1 mixed, 2 nested) || le32 dims (1..65536)
//!   || le16 block_count (1..256)                                          15 B
//!   block sizes        block_count x le32 (each 1..65536, sum = dims; mixed: one block = dims)
//!   permutation        dims x le32 (a bijection of 0..dims-1; mixed: identity)
//!   per block          n_b x n_b le64 row-major Q, then le64 orth_defect_up (finite, >= +0;
//!                      n_b = 1: Q = +-1 and orth_defect_up = +0)
//!   digest             33 B  u8 alg_id (1) || SHA-256(all preceding bytes)
//! The blob is a pure function of (seed, dims, layout, declared block sizes); buildParallel gives
//! the same bytes for every thread count.
const std = @import("std");
const prng = @import("prng.zig");
const q8 = @import("q8.zig");
const d2 = @import("definition2.zig");
const vs = @import("../../../query/vector_space.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const domain = "rural.canopy.vector-rotation/1";
comptime {
    if (domain.len != 30) @compileError("rural.canopy.vector-rotation/1 is 30 bytes");
}
pub const alg_sha256: u8 = 1;
comptime {
    if (alg_sha256 != vs.alg_sha256 or alg_sha256 != d2.alg_sha256) @compileError("alg_sha256 mismatch");
}

pub const Layout = d2.Layout;
pub const max_dims: u32 = d2.max_dims;
pub const max_blocks: usize = d2.max_blocks;
pub const equal_block_dims: u32 = d2.default_block_dims;
pub const max_build_threads: usize = 64;

pub const framing_bytes: usize = 1 + domain.len + 1;
pub const header_bytes: usize = framing_bytes + 8 + 1 + 4 + 2;
pub const digest_bytes: usize = 1 + Sha256.digest_length;

pub const Error = error{
    /// Input shorter than the record it announces, or a caller buffer too small.
    Truncated,
    TrailingByte,
    WrongDomain,
    WrongAlg,
    /// Unknown layout code.
    UnknownCode,
    ZeroSeed,
    /// A field outside its range (dims, block count, a block size, an input length).
    InvalidField,
    /// Block sizes do not sum to dims.
    SizeMismatch,
    /// The permutation is not a bijection of 0..dims-1.
    NotPermutation,
    /// A valid but non-canonical form (mixed with more than one block or a non-identity
    /// permutation, a 1x1 block other than +-1 or with a non-zero defect).
    NonCanonical,
    /// A non-finite matrix entry or defect, or a negative defect.
    NonFinite,
    BadDigest,
    /// The scratch buffer is smaller than scratchLen.
    ScratchTooSmall,
    /// The encoding does not fit in usize on this target.
    TooLarge,
    ThreadSpawnFailed,
    /// A directed-rounding helper left its exact domain (no valid block reaches this).
    DefectOutOfRange,
};

/// What to build: the definition's seed and bits layout (definition2.zig `Definition.seed`,
/// `Bits.layout`, `Bits.block_sizes[0..block_count]`) and the space's dims.
pub const Spec = struct {
    seed: u64,
    dims: u32,
    layout: Layout,
    /// nested only: the declared block sizes; empty = equal 1,024-dim blocks, seeded permutation.
    /// mixed: must be empty.
    declared: []const u32 = &.{},
};

/// The resolved block structure of a Spec.
pub const Plan = struct {
    dims: u32,
    block_count: u16,
    sizes: [max_blocks]u32,
    permuted: bool,

    pub fn maxBlock(self: *const Plan) u32 {
        var m: u32 = 0;
        for (self.sizes[0..self.block_count]) |s| m = @max(m, s);
        return m;
    }
};

pub fn plan(spec: Spec) Error!Plan {
    if (spec.seed == 0) return error.ZeroSeed;
    if (spec.dims < 1 or spec.dims > max_dims) return error.InvalidField;
    var p: Plan = .{ .dims = spec.dims, .block_count = 0, .sizes = [_]u32{0} ** max_blocks, .permuted = false };
    switch (spec.layout) {
        .mixed => {
            if (spec.declared.len != 0) return error.NonCanonical;
            p.block_count = 1;
            p.sizes[0] = spec.dims;
        },
        .nested => {
            if (spec.declared.len == 0) {
                const count = (spec.dims + equal_block_dims - 1) / equal_block_dims;
                p.block_count = @intCast(count);
                for (0..count) |b| p.sizes[b] = equal_block_dims;
                p.sizes[count - 1] = spec.dims - equal_block_dims * (count - 1);
                p.permuted = true;
            } else {
                if (spec.declared.len > max_blocks) return error.InvalidField;
                var sum: u64 = 0;
                for (spec.declared, 0..) |s, b| {
                    if (s < 1 or s > max_dims) return error.InvalidField;
                    sum += s;
                    p.sizes[b] = s;
                }
                if (sum != spec.dims) return error.SizeMismatch;
                p.block_count = @intCast(spec.declared.len);
            }
        },
    }
    return p;
}

fn blockBytes(n: u64) u64 {
    return n * n * 8 + 8;
}

fn encodedLenPlan(p: *const Plan) Error!usize {
    var total: u64 = header_bytes + 4 * @as(u64, p.block_count) + 4 * @as(u64, p.dims) + digest_bytes;
    for (p.sizes[0..p.block_count]) |s| total += blockBytes(s);
    if (total > std.math.maxInt(usize)) return error.TooLarge;
    return @intCast(total);
}

pub fn encodedLen(spec: Spec) Error!usize {
    const p = try plan(spec);
    return encodedLenPlan(&p);
}

/// f64 scratch per worker for a block of size n: A and Q (n x n each) and two n-vectors.
pub fn blockScratchLen(n: usize) usize {
    return 2 * n * n + 2 * n;
}

fn workerCount(p: *const Plan, num_threads: usize) usize {
    return @min(@max(num_threads, 1), @min(@as(usize, p.block_count), max_build_threads));
}

/// f64 elements of scratch needed by buildParallel(spec, ..., num_threads).
pub fn scratchLen(spec: Spec, num_threads: usize) Error!usize {
    const p = try plan(spec);
    const n: u64 = p.maxBlock();
    const per: u64 = 2 * n * n + 2 * n;
    const total = per * workerCount(&p, num_threads);
    if (total > std.math.maxInt(usize)) return error.TooLarge;
    return @intCast(total);
}

// ---- permutation ---------------------------------------------------------------------------

/// Seeded Fisher-Yates over `perm` (any type with get(i) u32 and set(i, u32)), starting from
/// the identity; identity only when the plan is not permuted.
fn fisherYates(seed: u64, p: *const Plan, perm: anytype) void {
    for (0..p.dims) |i| perm.set(i, @intCast(i));
    if (!p.permuted) return;
    var stream = prng.Stream.init(.permutation, seed, &.{});
    var i: usize = p.dims - 1;
    while (i >= 1) : (i -= 1) {
        const bound: u64 = i + 1;
        const t: u64 = (0 -% bound) % bound;
        var w = stream.next();
        while (w < t) w = stream.next();
        const j: usize = @intCast(w % bound);
        const a = perm.get(i);
        perm.set(i, perm.get(j));
        perm.set(j, a);
    }
}

const SlicePerm = struct {
    s: []u32,
    fn get(self: SlicePerm, i: usize) u32 {
        return self.s[i];
    }
    fn set(self: SlicePerm, i: usize, v: u32) void {
        self.s[i] = v;
    }
};

const BytesPerm = struct {
    s: []u8,
    fn get(self: BytesPerm, i: usize) u32 {
        return std.mem.readInt(u32, self.s[4 * i ..][0..4], .little);
    }
    fn set(self: BytesPerm, i: usize, v: u32) void {
        std.mem.writeInt(u32, self.s[4 * i ..][0..4], v, .little);
    }
};

/// The permutation of `p` (identity, or seeded Fisher-Yates) into `perm` (p.dims entries).
pub fn permutation(seed: u64, p: *const Plan, perm: []u32) void {
    std.debug.assert(perm.len == p.dims);
    fisherYates(seed, p, SlicePerm{ .s = perm });
}

// ---- one block -----------------------------------------------------------------------------

/// Fills column-major `a` (a[j*n + i] = A_ij) with the Gaussian matrix of block `block_index`,
/// drawn in row-major order (A_00, A_01, ...), the spare of the last pair dropped.
pub fn gaussianMatrix(seed: u64, block_index: u32, n: usize, a: []f64) void {
    std.debug.assert(a.len >= n * n);
    const ctx = prng.rotationContext(block_index);
    var stream = prng.Stream.init(.rotation, seed, &ctx);
    const total = n * n;
    var idx: usize = 0;
    while (idx < total) {
        const pair = prng.gaussianPair(&stream);
        a[(idx % n) * n + idx / n] = pair[0];
        if (idx + 1 < total) a[((idx + 1) % n) * n + (idx + 1) / n] = pair[1];
        idx += 2;
    }
}

/// Householder QR of column-major `a` (n x n, destroyed: column k keeps v_k from the diagonal
/// down), then Q with Mezzadri signs into column-major `q`. `rdiag` receives R_jj, `vvs` the
/// v.v of each step (0 for a skipped step and for k = n-1). The operation list is the one in the
/// file header.
pub fn householderQ(n: usize, a: []f64, q: []f64, rdiag: []f64, vvs: []f64) void {
    @setRuntimeSafety(false);
    std.debug.assert(n >= 1 and a.len >= n * n and q.len >= n * n and rdiag.len >= n and vvs.len >= n);
    for (vvs[0..n]) |*x| x.* = 0;
    var k: usize = 0;
    while (k + 1 < n) : (k += 1) {
        const ck = a[k * n ..][0..n];
        var ss: f64 = 0;
        for (k..n) |i| ss = ss + ck[i] * ck[i];
        const sigma = @sqrt(ss);
        if (sigma == 0) {
            rdiag[k] = ck[k];
            continue;
        }
        const alpha = if (ck[k] >= 0) -sigma else sigma;
        ck[k] = ck[k] - alpha;
        var vv: f64 = 0;
        for (k..n) |i| vv = vv + ck[i] * ck[i];
        vvs[k] = vv;
        for (k + 1..n) |j| reflect(ck, a[j * n ..][0..n], k, n, vv);
        rdiag[k] = alpha;
    }
    rdiag[n - 1] = a[(n - 1) * n + (n - 1)];

    for (0..n) |j| {
        const cj = q[j * n ..][0..n];
        for (cj, 0..) |*x, i| x.* = if (i == j) 1.0 else 0.0;
    }
    var kk: usize = n - 1;
    while (kk > 0) {
        kk -= 1;
        if (vvs[kk] == 0) continue; // skipped step (sigma = 0): no reflector
        const ck = a[kk * n ..][0..n];
        for (kk..n) |j| reflect(ck, q[j * n ..][0..n], kk, n, vvs[kk]);
    }
    for (0..n) |j| {
        if (rdiag[j] < 0) {
            for (q[j * n ..][0..n]) |*x| x.* = -x.*;
        }
    }
}

/// col[i] -= tau * v[i] for i = k..n-1, tau = (2.0 * sum_i v_i * col_i) / vv, sums i ascending.
inline fn reflect(v: []const f64, col: []f64, k: usize, n: usize, vv: f64) void {
    @setRuntimeSafety(false);
    var d: f64 = 0;
    for (k..n) |i| d = d + v[i] * col[i];
    const tau = (2.0 * d) / vv;
    for (k..n) |i| col[i] = col[i] - tau * v[i];
}

/// RU(x * x) for finite x; below the exact domain of q8.mulUp (|x| < 2^-400) the bound 2^-800.
fn sqUp(x: f64) Error!f64 {
    if (x == 0) return 0.0;
    if (@abs(x) < 0x1p-400) return 0x1p-800;
    return q8.mulUp(x, x) catch error.DefectOutOfRange;
}

/// orth_defect_up of a block (section 4.6 item 6): an upper bound of
/// ||Q^T Q - I||_F with the stored entries read as exact reals. `cols` is Q column-major
/// (cols[j*n + k] = Q_kj); `c` is n f64 of scratch. Operation list:
///   n = 1: +0.
///   gamma = RU((n+2)u / (1 - (n+2)u)), u = 2^-53 (numerator and denominator exact);
///   c_j = RU(sqrt(RU-sum_k RU(Q_kj^2))), k ascending;
///   for i = 0..n-1, j = i..n-1 (row-major over the upper triangle):
///     d = fl(sum_k Q_ki * Q_kj) (plain, k ascending, from +0);
///     e = max(|RU(d - [i = j])|, |RD(d - [i = j])|);
///     a_ij = RU(RU(e + RU(RU(gamma * c_i) * c_j)) + n * 2^-1074);
///     acc = RU(acc + RU(a_ij^2)) for i = j, RU(acc + RU(2 * RU(a_ij^2))) for i < j;
///   delta = RU(sqrt(acc)).
pub fn orthDefectUp(n: usize, cols: []const f64, c: []f64) Error!f64 {
    std.debug.assert(cols.len >= n * n and c.len >= n);
    if (n == 1) return 0.0;
    const nu: f64 = @as(f64, @floatFromInt(n + 2)) * 0x1p-53;
    const gamma = q8.divUp(nu, 1.0 - nu) catch return error.DefectOutOfRange;
    for (0..n) |j| {
        var s: f64 = 0;
        for (cols[j * n ..][0..n]) |x| s = q8.addUp(s, try sqUp(x));
        c[j] = q8.sqrtUp(s) catch return error.DefectOutOfRange;
    }
    const under: f64 = @bitCast(@as(u64, n)); // n * 2^-1074, exact
    var acc: f64 = 0;
    for (0..n) |i| {
        const ci = cols[i * n ..][0..n];
        const gci = q8.mulUp(gamma, c[i]) catch return error.DefectOutOfRange;
        for (i..n) |j| {
            const d = plainDot(ci, cols[j * n ..][0..n]);
            const delta: f64 = if (i == j) 1.0 else 0.0;
            const e = @max(@abs(q8.addUp(d, -delta)), @abs(q8.addDown(d, -delta)));
            const g = q8.mulUp(gci, c[j]) catch return error.DefectOutOfRange;
            const a = q8.addUp(q8.addUp(e, g), under);
            var term = try sqUp(a);
            if (i != j) term = q8.mulUp(2.0, term) catch return error.DefectOutOfRange;
            acc = q8.addUp(acc, term);
        }
    }
    if (!std.math.isFinite(acc)) return error.DefectOutOfRange;
    return q8.sqrtUp(acc) catch error.DefectOutOfRange;
}

fn plainDot(x: []const f64, y: []const f64) f64 {
    @setRuntimeSafety(false);
    var d: f64 = 0;
    for (x, y) |a, b| d = d + a * b;
    return d;
}

/// One block: Gaussian matrix, QR, Mezzadri signs, finiteness check and defect. `scratch` holds
/// at least blockScratchLen(n) f64; on return its first n*n entries are Q column-major.
pub fn buildBlock(seed: u64, block_index: u32, n: usize, scratch: []f64) Error!f64 {
    if (scratch.len < blockScratchLen(n)) return error.ScratchTooSmall;
    const q = scratch[0 .. n * n];
    const a = scratch[n * n .. 2 * n * n];
    const rdiag = scratch[2 * n * n ..][0..n];
    const vvs = scratch[2 * n * n + n ..][0..n];
    gaussianMatrix(seed, block_index, n, a);
    householderQ(n, a, q, rdiag, vvs);
    for (q) |x| if (!std.math.isFinite(x)) return error.NonFinite;
    return orthDefectUp(n, q, rdiag);
}

// ---- build ---------------------------------------------------------------------------------

const Offsets = struct {
    sizes: usize,
    perm: usize,
    blocks: [max_blocks]usize,
    digest: usize,
};

fn offsets(p: *const Plan) Offsets {
    var o: Offsets = .{ .sizes = header_bytes, .perm = header_bytes + 4 * @as(usize, p.block_count), .blocks = undefined, .digest = 0 };
    var at: usize = o.perm + 4 * @as(usize, p.dims);
    for (p.sizes[0..p.block_count], 0..) |s, b| {
        o.blocks[b] = at;
        at += @intCast(blockBytes(s));
    }
    o.digest = at;
    return o;
}

fn writeBlock(dst: []u8, n: usize, q: []const f64, defect: f64) void {
    // Stored row-major: entry (i, j) = Q_ij = q[j*n + i].
    for (0..n) |i| {
        for (0..n) |j| {
            std.mem.writeInt(u64, dst[8 * (i * n + j) ..][0..8], @bitCast(q[j * n + i]), .little);
        }
    }
    std.mem.writeInt(u64, dst[8 * n * n ..][0..8], @bitCast(defect), .little);
}

fn buildOne(seed: u64, p: *const Plan, o: *const Offsets, b: usize, dst: []u8, scratch: []f64) Error!void {
    const n: usize = p.sizes[b];
    const defect = try buildBlock(seed, @intCast(b), n, scratch);
    writeBlock(dst[o.blocks[b]..][0..@intCast(blockBytes(n))], n, scratch[0 .. n * n], defect);
}

/// Single-threaded build into `out`; equal to buildParallel at any thread count.
pub fn build(spec: Spec, out: []u8, scratch: []f64) Error![]u8 {
    return buildParallel(spec, out, scratch, 1);
}

/// Block-parallel build into `out` (blocks are independent; the bytes do not depend on
/// num_threads). `scratch` holds scratchLen(spec, num_threads) f64. On error the content of
/// `out` is unspecified and no length is returned.
pub fn buildParallel(spec: Spec, out: []u8, scratch: []f64, num_threads: usize) Error![]u8 {
    const p = try plan(spec);
    const total = try encodedLenPlan(&p);
    if (out.len < total) return error.Truncated;
    const workers = workerCount(&p, num_threads);
    const nmax: usize = p.maxBlock();
    const per = blockScratchLen(nmax);
    if (scratch.len < per * workers) return error.ScratchTooSmall;
    const dst = out[0..total];
    const o = offsets(&p);

    dst[0] = @intCast(domain.len);
    @memcpy(dst[1..][0..domain.len], domain);
    dst[1 + domain.len] = alg_sha256;
    std.mem.writeInt(u64, dst[framing_bytes..][0..8], spec.seed, .little);
    dst[framing_bytes + 8] = @intFromEnum(spec.layout);
    std.mem.writeInt(u32, dst[framing_bytes + 9 ..][0..4], p.dims, .little);
    std.mem.writeInt(u16, dst[framing_bytes + 13 ..][0..2], p.block_count, .little);
    for (p.sizes[0..p.block_count], 0..) |s, b| std.mem.writeInt(u32, dst[o.sizes + 4 * b ..][0..4], s, .little);

    fisherYates(spec.seed, &p, BytesPerm{ .s = dst[o.perm..][0 .. 4 * @as(usize, p.dims)] });

    if (workers <= 1) {
        for (0..p.block_count) |b| try buildOne(spec.seed, &p, &o, b, dst, scratch[0..per]);
    } else {
        const Ctx = struct {
            seed: u64,
            p: *const Plan,
            o: *const Offsets,
            dst: []u8,
            next: std.atomic.Value(usize),
            failed: std.atomic.Value(u16),

            fn run(ctx: *@This(), mine: []f64) void {
                while (true) {
                    const b = ctx.next.fetchAdd(1, .monotonic);
                    if (b >= ctx.p.block_count) return;
                    buildOne(ctx.seed, ctx.p, ctx.o, b, ctx.dst, mine) catch |e| {
                        ctx.failed.store(@intFromError(e), .release);
                        return;
                    };
                }
            }
        };
        var ctx: Ctx = .{ .seed = spec.seed, .p = &p, .o = &o, .dst = dst, .next = .init(0), .failed = .init(0) };
        var threads: [max_build_threads - 1]std.Thread = undefined;
        var spawned: usize = 0;
        var spawn_err = false;
        while (spawned < workers - 1) : (spawned += 1) {
            const mine = scratch[(spawned + 1) * per ..][0..per];
            threads[spawned] = std.Thread.spawn(.{}, Ctx.run, .{ &ctx, mine }) catch {
                spawn_err = true;
                break;
            };
        }
        Ctx.run(&ctx, scratch[0..per]);
        for (threads[0..spawned]) |t| t.join();
        if (spawn_err) return error.ThreadSpawnFailed;
        const code = ctx.failed.load(.acquire);
        if (code != 0) return @as(Error, @errorCast(@errorFromInt(code)));
    }

    var digest: [32]u8 = undefined;
    Sha256.hash(dst[0..o.digest], &digest, .{});
    dst[o.digest] = alg_sha256;
    @memcpy(dst[o.digest + 1 ..][0..32], &digest);
    return dst;
}

// ---- decode --------------------------------------------------------------------------------

/// A decoded C-ROT blob: a checked view over the caller's bytes (no copy).
pub const Rotation = struct {
    bytes: []const u8,
    seed: u64,
    layout: Layout,
    dims: u32,
    block_count: u16,

    pub fn blockSize(self: *const Rotation, b: usize) u32 {
        return std.mem.readInt(u32, self.bytes[header_bytes + 4 * b ..][0..4], .little);
    }

    /// First rotated coordinate of block b.
    pub fn blockStart(self: *const Rotation, b: usize) usize {
        var at: usize = 0;
        for (0..b) |c| at += self.blockSize(c);
        return at;
    }

    pub fn perm(self: *const Rotation, i: usize) u32 {
        return std.mem.readInt(u32, self.bytes[self.permOffset() + 4 * i ..][0..4], .little);
    }

    fn permOffset(self: *const Rotation) usize {
        return header_bytes + 4 * @as(usize, self.block_count);
    }

    fn blockOffset(self: *const Rotation, b: usize) usize {
        var at: usize = self.permOffset() + 4 * @as(usize, self.dims);
        for (0..b) |c| at += @intCast(blockBytes(self.blockSize(c)));
        return at;
    }

    /// Q_ij of block b.
    pub fn entry(self: *const Rotation, b: usize, i: usize, j: usize) f64 {
        const n: usize = self.blockSize(b);
        return readF64(self.bytes, self.blockOffset(b) + 8 * (i * n + j));
    }

    pub fn defect(self: *const Rotation, b: usize) f64 {
        const n: usize = self.blockSize(b);
        return readF64(self.bytes, self.blockOffset(b) + 8 * n * n);
    }

    /// The stored rows of block b (n*n le64, row-major).
    pub fn blockMatrixBytes(self: *const Rotation, b: usize) []const u8 {
        const n: usize = self.blockSize(b);
        return self.bytes[self.blockOffset(b)..][0 .. 8 * n * n];
    }

    /// The trailing digest alg_id || SHA-256.
    pub fn digest(self: *const Rotation) *const [digest_bytes]u8 {
        return self.bytes[self.bytes.len - digest_bytes ..][0..digest_bytes];
    }
};

fn readF64(bytes: []const u8, at: usize) f64 {
    return @bitCast(std.mem.readInt(u64, bytes[at..][0..8], .little));
}

/// Strict decode. Order of refusal: framing (Truncated, WrongDomain, WrongAlg), header fields
/// (ZeroSeed, UnknownCode, InvalidField), block sizes (InvalidField, SizeMismatch, NonCanonical
/// for mixed), exact length (Truncated, TrailingByte), digest (WrongAlg, BadDigest), permutation
/// (NotPermutation, NonCanonical for mixed), entries and defects (NonFinite, NonCanonical).
pub fn decode(bytes: []const u8) Error!Rotation {
    if (bytes.len < header_bytes) return error.Truncated;
    if (bytes[0] != domain.len or !std.mem.eql(u8, bytes[1..][0..domain.len], domain)) return error.WrongDomain;
    if (bytes[1 + domain.len] != alg_sha256) return error.WrongAlg;
    const seed = std.mem.readInt(u64, bytes[framing_bytes..][0..8], .little);
    if (seed == 0) return error.ZeroSeed;
    const layout: Layout = switch (bytes[framing_bytes + 8]) {
        1 => .mixed,
        2 => .nested,
        else => return error.UnknownCode,
    };
    const dims = std.mem.readInt(u32, bytes[framing_bytes + 9 ..][0..4], .little);
    if (dims < 1 or dims > max_dims) return error.InvalidField;
    const block_count = std.mem.readInt(u16, bytes[framing_bytes + 13 ..][0..2], .little);
    if (block_count < 1 or block_count > max_blocks) return error.InvalidField;
    if (bytes.len < header_bytes + 4 * @as(usize, block_count)) return error.Truncated;
    var sum: u64 = 0;
    var total: u64 = header_bytes + 4 * @as(u64, block_count) + 4 * @as(u64, dims) + digest_bytes;
    for (0..block_count) |b| {
        const s = std.mem.readInt(u32, bytes[header_bytes + 4 * b ..][0..4], .little);
        if (s < 1 or s > max_dims) return error.InvalidField;
        sum += s;
        total += blockBytes(s);
    }
    if (sum != dims) return error.SizeMismatch;
    if (layout == .mixed and block_count != 1) return error.NonCanonical;
    if (bytes.len < total) return error.Truncated;
    if (bytes.len > total) return error.TrailingByte;

    const body_len = bytes.len - digest_bytes;
    if (bytes[body_len] != alg_sha256) return error.WrongAlg;
    var digest: [32]u8 = undefined;
    Sha256.hash(bytes[0..body_len], &digest, .{});
    if (!std.mem.eql(u8, &digest, bytes[body_len + 1 ..][0..32])) return error.BadDigest;

    const r: Rotation = .{ .bytes = bytes, .seed = seed, .layout = layout, .dims = dims, .block_count = block_count };
    var seen = std.StaticBitSet(max_dims).initEmpty();
    const po = r.permOffset();
    for (0..dims) |i| {
        const v = std.mem.readInt(u32, bytes[po + 4 * i ..][0..4], .little);
        if (v >= dims or seen.isSet(v)) return error.NotPermutation;
        seen.set(v);
    }
    if (layout == .mixed) {
        for (0..dims) |i| {
            if (std.mem.readInt(u32, bytes[po + 4 * i ..][0..4], .little) != i) return error.NonCanonical;
        }
    }
    var at: usize = po + 4 * @as(usize, dims);
    for (0..block_count) |b| {
        const n: usize = r.blockSize(b);
        for (0..n * n) |e| {
            if (!std.math.isFinite(readF64(bytes, at + 8 * e))) return error.NonFinite;
        }
        const defect_bits = std.mem.readInt(u64, bytes[at + 8 * n * n ..][0..8], .little);
        const defect: f64 = @bitCast(defect_bits);
        if (!std.math.isFinite(defect) or (defect_bits >> 63) != 0) return error.NonFinite;
        if (n == 1) {
            const q = readF64(bytes, at);
            if (!(q == 1.0 or q == -1.0) or defect_bits != 0) return error.NonCanonical;
        }
        at += @intCast(blockBytes(n));
    }
    return r;
}

// ---- apply ---------------------------------------------------------------------------------

/// y = R x for an f64 row: x'_i = x[perm[i]], then per block y_i = sum_j Q_ij * x'_j
/// (accumulator from +0, j ascending). x.len and out.len must equal dims; x and out must not
/// overlap.
pub fn apply(r: *const Rotation, x: []const f64, out: []f64) Error!void {
    if (x.len != r.dims or out.len != r.dims) return error.InvalidField;
    applyGeneric(f64, r, x, out);
}

/// y = R x for an f32 row (each coordinate widened to f64 exactly), same order as `apply`.
pub fn applyF32(r: *const Rotation, x: []const f32, out: []f64) Error!void {
    if (x.len != r.dims or out.len != r.dims) return error.InvalidField;
    applyGeneric(f32, r, x, out);
}

fn applyGeneric(comptime T: type, r: *const Rotation, x: []const T, out: []f64) void {
    var start: usize = 0;
    var at: usize = r.permOffset() + 4 * @as(usize, r.dims);
    for (0..r.block_count) |b| {
        const n: usize = r.blockSize(b);
        for (0..n) |i| {
            var acc: f64 = 0;
            for (0..n) |j| {
                const xj: f64 = x[r.perm(start + j)];
                acc = acc + readF64(r.bytes, at + 8 * (i * n + j)) * xj;
            }
            out[start + i] = acc;
        }
        start += n;
        at += @intCast(blockBytes(n));
    }
}
