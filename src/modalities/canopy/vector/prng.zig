//! Canopy CV-10: the seeded stream `rural.canopy.stream/1`, the uniform and Gaussian samplers and
//! the in-tree binary64 logarithm (master spec chapter 21 section 4.6 items 1-4, section 4.5 item 4,
//! section 5.9; RF-181). This file is the scalar reference: the operation lists
//! below are the definition, and every target gives the same bits because each step is one IEEE
//! binary64 operation in round-to-nearest (+, -, *, /, @sqrt only; no fused multiply-add, no
//! library transcendental). Pure: std only, no IO, no allocation.
//!
//! Stream (section 4.6 item 1):
//!   key     = SHA-256(u8 21 || "rural.canopy.stream/1" || u8 purpose || le64 seed || context)
//!   block_j = SHA-256(key || le64 j), j = 0, 1, ...; each block is four le64 words, read in order.
//!   purpose 1 rotation Gaussians (context le32 block_index), 2 permutation (empty),
//!   3 query rounding (SHA-256 of the query's le32 bit patterns), 4 graph build order
//!   (le32 partition || le32 ordinal; the key itself is the sort key).
//!   The purpose byte separates the rotation and permutation inputs from the query-rounding input
//!   (design note CANOPY-B F4).
//! Uniform (item 2): m = w >> 12, u = (2m + 1) * 2^-53, exact, in (0, 1), u(w) + u(~w) = 1.
//! Gaussian (item 3, Marsaglia polar): v = (2m + 1 - 2^52) * 2^-52 per word (exact, never 0);
//!   s = v1*v1 + v2*v2; reject the pair if s >= 1; f = sqrt((-2.0 * ln(s)) / s); out v1*f, v2*f.
//!   A buffer is filled in order with whole pairs; a spare value at the end is dropped.
//! Logarithm (item 4): see `ln`.
const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const domain = "rural.canopy.stream/1";
comptime {
    if (domain.len != 21) @compileError("rural.canopy.stream/1 is 21 bytes");
}

pub const Purpose = enum(u8) {
    rotation = 1,
    permutation = 2,
    query_rounding = 3,
    graph_order = 4,
};

/// Bytes of the key preimage before `context`: u8 len(domain) || domain || u8 purpose || le64 seed.
pub const head_bytes: usize = 1 + domain.len + 1 + 8;
/// Offset of the purpose byte inside the key preimage.
pub const purpose_offset: usize = 1 + domain.len;

/// The key preimage before `context` (exposed for the domain-separation test, F4).
pub fn keyHead(purpose: Purpose, seed: u64) [head_bytes]u8 {
    var h: [head_bytes]u8 = undefined;
    h[0] = @intCast(domain.len);
    @memcpy(h[1..][0..domain.len], domain);
    h[purpose_offset] = @intFromEnum(purpose);
    std.mem.writeInt(u64, h[purpose_offset + 1 ..][0..8], seed, .little);
    return h;
}

pub fn key(purpose: Purpose, seed: u64, context: []const u8) [32]u8 {
    var hasher = Sha256.init(.{});
    const head = keyHead(purpose, seed);
    hasher.update(&head);
    hasher.update(context);
    var out: [32]u8 = undefined;
    hasher.final(&out);
    return out;
}

/// Context of purpose 1: le32 block_index.
pub fn rotationContext(block_index: u32) [4]u8 {
    var c: [4]u8 = undefined;
    std.mem.writeInt(u32, &c, block_index, .little);
    return c;
}

/// Context of purpose 3: SHA-256 of the query's le32 bit patterns, in coordinate order.
pub fn queryContext(query: []const f32) [32]u8 {
    var hasher = Sha256.init(.{});
    for (query) |x| {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, @bitCast(x), .little);
        hasher.update(&b);
    }
    var out: [32]u8 = undefined;
    hasher.final(&out);
    return out;
}

/// Context of purpose 4: le32 partition || le32 ordinal.
pub fn graphContext(partition: u32, ordinal: u32) [8]u8 {
    var c: [8]u8 = undefined;
    std.mem.writeInt(u32, c[0..4], partition, .little);
    std.mem.writeInt(u32, c[4..8], ordinal, .little);
    return c;
}

/// block_j = SHA-256(key || le64 j).
pub fn block(k: [32]u8, j: u64) [32]u8 {
    var hasher = Sha256.init(.{});
    hasher.update(&k);
    var jb: [8]u8 = undefined;
    std.mem.writeInt(u64, &jb, j, .little);
    hasher.update(&jb);
    var out: [32]u8 = undefined;
    hasher.final(&out);
    return out;
}

/// The word stream of one key: words of block 0, then block 1, ..., each block as four le64 words.
pub const Stream = struct {
    key: [32]u8,
    /// Index of the next block to hash.
    next_block: u64 = 0,
    words: [4]u64 = undefined,
    /// Next unread word in `words`; 4 = empty.
    pos: u8 = 4,

    pub fn init(purpose: Purpose, seed: u64, context: []const u8) Stream {
        return .{ .key = key(purpose, seed, context) };
    }

    pub fn fromKey(k: [32]u8) Stream {
        return .{ .key = k };
    }

    pub fn next(self: *Stream) u64 {
        if (self.pos == 4) {
            const b = block(self.key, self.next_block);
            self.next_block += 1;
            for (0..4) |i| self.words[i] = std.mem.readInt(u64, b[8 * i ..][0..8], .little);
            self.pos = 0;
        }
        const w = self.words[self.pos];
        self.pos += 1;
        return w;
    }
};

/// u = (2m + 1) * 2^-53 with m = w >> 12: exact, in the open interval (0, 1).
pub fn uniform(w: u64) f64 {
    const m: u64 = w >> 12;
    const odd: f64 = @floatFromInt(2 * m + 1); // < 2^53, exact
    return odd * 0x1p-53;
}

/// v = (2m + 1 - 2^52) * 2^-52 with m = w >> 12: exact, in (-1, 1), never 0.
pub fn polarCoordinate(w: u64) f64 {
    const m: i64 = @intCast(w >> 12);
    const odd: f64 = @floatFromInt(2 * m + 1 - (@as(i64, 1) << 52)); // |.| < 2^52, exact
    return odd * 0x1p-52;
}

// ---- logarithm -----------------------------------------------------------------------------

/// ln2_hi = floor(ln 2 * 2^32) * 2^-32 (32 significant bits, so k * ln2_hi is exact for |k| <= 2^21).
pub const ln2_hi: f64 = @as(f64, 0xB17217F7) * 0x1p-32;
/// ln2_lo = RN(ln 2 - ln2_hi); recomputed from a big-integer ln 2 in prng_test.zig.
pub const ln2_lo: f64 = @bitCast(@as(u64, 0x3DEA39EF35793C76));

/// Greatest binary64 significand (bits 0..51) of a value in [1, 2) that is below sqrt(2):
/// RD(sqrt 2) = 0x3FF6A09E667F3BCC (verified in prng_test.zig by exact integer squaring).
pub const sqrt2_down_fraction: u64 = 0x6A09E667F3BCC;

/// Number of series coefficients 2/3, 2/5, ..., 2/23.
pub const series_terms: usize = 11;

/// Series coefficients c_i = 2 / (2i + 1), i = 1..11, each one binary64 division.
pub fn seriesCoefficient(i: usize) f64 {
    std.debug.assert(i >= 1 and i <= series_terms);
    const den: f64 = @floatFromInt(2 * i + 1);
    return 2.0 / den;
}

/// Natural logarithm of a normal positive binary64 x (section 4.6 item 4). Operation list:
///   x = 2^k * m by bit extraction, m in [sqrt(1/2), sqrt(2));
///   f = m - 1 (exact); s = f / (2 + f); w = s * s;
///   t = c_11; t = c_i + w * t for i = 10 down to 1; R = w * t       (c_i = 2 / (2i + 1));
///   h = 0.5 * f * f   (as (0.5 * f) * f);
///   k = 0:  f - (h - s * (h + R))
///   k != 0: k * ln2_hi - ((h - (s * (h + R) + k * ln2_lo)) - f)
/// Precondition (asserted): x is normal, positive and finite. Not correctly rounded; the error is
/// measured against a big-integer reference in prng_test.zig.
pub fn ln(x: f64) f64 {
    const bits: u64 = @bitCast(x);
    const biased: u64 = bits >> 52;
    std.debug.assert(biased >= 1 and biased <= 0x7FE); // normal, positive, finite
    const fraction: u64 = bits & ((@as(u64, 1) << 52) - 1);
    var k: i64 = @as(i64, @intCast(biased)) - 1023;
    var m_bits: u64 = (@as(u64, 1023) << 52) | fraction; // m in [1, 2)
    if (fraction > sqrt2_down_fraction) {
        m_bits = (@as(u64, 1022) << 52) | fraction; // m / 2 in [sqrt(1/2), 1)
        k += 1;
    }
    const m: f64 = @bitCast(m_bits);
    const f = m - 1.0;
    const s = f / (2.0 + f);
    const w = s * s;
    var t: f64 = seriesCoefficient(series_terms);
    var i: usize = series_terms - 1;
    while (i >= 1) : (i -= 1) {
        t = seriesCoefficient(i) + w * t;
    }
    const r = w * t;
    const h = (0.5 * f) * f;
    if (k == 0) return f - (h - s * (h + r));
    const kf: f64 = @floatFromInt(k);
    return kf * ln2_hi - ((h - (s * (h + r) + kf * ln2_lo)) - f);
}

// ---- Gaussian ------------------------------------------------------------------------------

/// One accepted Marsaglia polar pair from `stream` (rejected pairs are consumed and skipped).
pub fn gaussianPair(stream: *Stream) [2]f64 {
    while (true) {
        const v1 = polarCoordinate(stream.next());
        const v2 = polarCoordinate(stream.next());
        const s = v1 * v1 + v2 * v2;
        if (s >= 1.0) continue;
        const f = @sqrt((-2.0 * ln(s)) / s);
        return .{ v1 * f, v2 * f };
    }
}

/// Fills `out` in index order with Gaussians, two per accepted pair; the spare of the last pair
/// is dropped when out.len is odd.
pub fn fillGaussian(stream: *Stream, out: []f64) void {
    var i: usize = 0;
    while (i < out.len) {
        const p = gaussianPair(stream);
        out[i] = p[0];
        if (i + 1 < out.len) out[i + 1] = p[1];
        i += 2;
    }
}
