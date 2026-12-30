//! Canopy CV-01: canonical codec of the durable vector-index definition `rural.vector-definition/2`
//! (master spec chapter 21 section 5.6; framing section 5; D-R53, D-R54, D-R57; RF-180, RF-181, RF-184).
//! Pure: imports std only; no IO, no allocation, caller buffers. `rural.vector-definition/1`
//! (an older format, not in this tree) is frozen and is not accepted here (lineage, section 16.7).
//!
//! Record, integers little-endian, every field present exactly as listed:
//!   u8 len(domain) || domain || u8 alg_id (1 = SHA-256)             framing, section 5
//!   space_id          33 B  u8 alg_id (1) || 32 B                   (src/query/vector_space.zig)
//!   u8 budget_class   0 unspecified | 1 tiny | 2 mid | 3 server     as /1
//!   u8 retention      0 unspecified | 1 retained | 2 not_retained   as /1
//!     [retained only] le16 len || locator   1..255 B, valid UTF-8, no NUL, as /1
//!   le64 seed         != 0 (rotation seed, graph order seed, query-rounding seed base)
//!   u8 default_class  1 exact | 2 bounded | 3 approximate
//!   u8 default_delta_log2   1..64 (default failure budget delta = 2^-n)
//!   u8 q8             0 off | 1 on
//!   u8 bits_on        0 off, nothing follows | 1 on, then:
//!     u8 layout       1 mixed | 2 nested
//!     le16 block_count || block_count x le32 block size
//!       mixed: 0. nested: 0 means equal 1,024-dim blocks (rule of section 4.4), otherwise the
//!       declared boundaries (each 1..65536, sum <= 65536).
//!     u8 planes       1..4 (P <= 4)
//!     u8 level_count (1..max_levels) || level_count x (le32 prefix 1..65536, u8 planes 1..planes)
//!       strictly ascending by (prefix, planes); for nested with declared blocks every prefix is a
//!       cumulative block boundary (levels are whole-block prefixes).
//!   u8 graph_on       0 off, nothing follows | 1 on, then:
//!     le16 R (>= 1) || le16 L_build (>= R) || le16 alpha_num || le16 alpha_den (>= 1, alpha_num >= alpha_den)
//!     || le32 min_rows (>= 1)
//!   query defaults: u8 B_q (1..16) || le16 L_search (>= 1) || le16 gamma_num || le16 gamma_den (>= 1)
//! Dependencies: bits_on requires q8 on; graph_on requires bits_on; default_class bounded requires bits_on.
//! The embedding model is pinned through space_id. |record| = min_encoding_bytes .. max_encoding_bytes.
//! definition_id = u8 alg_id (1) || SHA-256(the whole record): the framing already puts alg_id right
//! after the domain, which is the /1 convention's preimage.
//! Decode is strict and canonical: exact length, known codes, canonical order, no
//! trailing byte; the decoded locator borrows from the input bytes.
const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const domain = "rural.vector-definition/2";
comptime {
    if (domain.len != 25) @compileError("rural.vector-definition/2 is 25 bytes");
}
pub const alg_sha256: u8 = 1;
pub const space_id_bytes: usize = 33;
pub const max_locator_bytes: usize = 255;
pub const max_dims: u32 = 65536;
pub const max_planes: u8 = 4;
pub const max_blocks: usize = 256;
pub const max_levels: usize = 64;
pub const max_query_bits: u8 = 16;
pub const max_delta_log2: u8 = 64;
pub const default_block_dims: u32 = 1024;

const framing_bytes: usize = 1 + domain.len + 1;
/// framing, space_id, budget, retention, seed, class, delta, q8, bits_on, graph_on, query defaults.
const fixed_bytes: usize = framing_bytes + space_id_bytes + 1 + 1 + 8 + 1 + 1 + 1 + 1 + 1 + 7;
const bits_head_bytes: usize = 1 + 2 + 1 + 1;
const level_bytes: usize = 5;
const graph_bytes: usize = 2 + 2 + 2 + 2 + 4;
pub const min_encoding_bytes: usize = fixed_bytes;
pub const max_encoding_bytes: usize = fixed_bytes + (2 + max_locator_bytes) + bits_head_bytes + 4 * max_blocks + level_bytes * max_levels + graph_bytes;

pub const BudgetClass = enum(u8) { unspecified = 0, tiny = 1, mid = 2, server = 3 };
pub const Retention = enum(u8) { unspecified = 0, retained = 1, not_retained = 2 };
pub const AnswerClass = enum(u8) { exact = 1, bounded = 2, approximate = 3 };
pub const Layout = enum(u8) { mixed = 1, nested = 2 };

pub const Level = struct { prefix: u32, planes: u8 };

pub const Bits = struct {
    layout: Layout,
    /// Only block_sizes[0..block_count] is meaningful; the rest is ignored by every function here.
    block_count: u16,
    block_sizes: [max_blocks]u32,
    planes: u8,
    level_count: u8,
    levels: [max_levels]Level,
};

pub const Graph = struct { r: u16, l_build: u16, alpha_num: u16, alpha_den: u16, min_rows: u32 };
pub const Query = struct { b_q: u8, l_search: u16, gamma_num: u16, gamma_den: u16 };

pub const Definition = struct {
    space_id: [space_id_bytes]u8,
    budget_class: BudgetClass,
    retention: Retention,
    /// Non-empty iff retention == retained.
    locator: []const u8,
    seed: u64,
    default_class: AnswerClass,
    default_delta_log2: u8,
    q8: bool,
    bits: ?Bits,
    graph: ?Graph,
    query: Query,
};

/// Typed refusals: no partial result is ever returned.
pub const Error = error{
    /// Input shorter than the record it announces, or output buffer too small.
    Truncated,
    /// Bytes after the end of a complete record.
    TrailingByte,
    WrongDomain,
    WrongAlg,
    /// An enum or flag byte with no defined meaning.
    UnknownCode,
    ZeroSeed,
    /// planes outside 1..4 (record or level).
    PlanesOutOfRange,
    /// A length or order that has a different canonical form (counts, ordering, unused fields).
    NonCanonical,
    /// A field outside its range, or a violated dependency.
    InvalidField,
};
pub const DefinitionId = [1 + Sha256.digest_length]u8;

fn validLocator(bytes: []const u8, retained: bool) bool {
    if (!retained) return bytes.len == 0;
    return bytes.len >= 1 and bytes.len <= max_locator_bytes and std.mem.indexOfScalar(u8, bytes, 0) == null and std.unicode.utf8ValidateSlice(bytes);
}

fn validateBits(b: Bits) Error!void {
    if (b.planes < 1 or b.planes > max_planes) return error.PlanesOutOfRange;
    if (b.block_count > max_blocks) return error.NonCanonical;
    const blocks = b.block_sizes[0..b.block_count];
    switch (b.layout) {
        .mixed => if (b.block_count != 0) return error.NonCanonical,
        .nested => {
            var sum: u64 = 0;
            for (blocks) |s| {
                if (s < 1 or s > max_dims) return error.InvalidField;
                sum += s;
            }
            if (sum > max_dims) return error.InvalidField;
        },
    }
    if (b.level_count < 1 or b.level_count > max_levels) return error.NonCanonical;
    var prev: ?Level = null;
    for (b.levels[0..b.level_count]) |l| {
        if (l.planes < 1 or l.planes > b.planes) return error.PlanesOutOfRange;
        if (l.prefix < 1 or l.prefix > max_dims) return error.InvalidField;
        if (prev) |p| {
            if (l.prefix < p.prefix or (l.prefix == p.prefix and l.planes <= p.planes)) return error.NonCanonical;
        }
        prev = l;
        if (b.layout == .nested and b.block_count > 0) {
            var edge: u64 = 0;
            var hit = false;
            for (blocks) |s| {
                edge += s;
                if (edge == l.prefix) hit = true;
            }
            if (!hit) return error.InvalidField;
        }
    }
}

pub fn validate(d: Definition) Error!void {
    if (d.space_id[0] != alg_sha256) return error.WrongAlg;
    if (!validLocator(d.locator, d.retention == .retained)) return error.InvalidField;
    if (d.seed == 0) return error.ZeroSeed;
    if (d.default_delta_log2 < 1 or d.default_delta_log2 > max_delta_log2) return error.InvalidField;
    if (d.bits != null and !d.q8) return error.InvalidField;
    if (d.graph != null and d.bits == null) return error.InvalidField;
    if (d.default_class == .bounded and d.bits == null) return error.InvalidField;
    if (d.bits) |b| try validateBits(b);
    if (d.graph) |g| {
        if (g.r < 1 or g.l_build < g.r or g.alpha_den < 1 or g.alpha_num < g.alpha_den or g.min_rows < 1) return error.InvalidField;
    }
    const q = d.query;
    if (q.b_q < 1 or q.b_q > max_query_bits or q.l_search < 1 or q.gamma_den < 1) return error.InvalidField;
}

pub fn encodedLen(d: Definition) Error!usize {
    try validate(d);
    var n: usize = fixed_bytes;
    if (d.retention == .retained) n += 2 + d.locator.len;
    if (d.bits) |b| n += bits_head_bytes + 4 * @as(usize, b.block_count) + level_bytes * @as(usize, b.level_count);
    if (d.graph != null) n += graph_bytes;
    return n;
}

fn emit(sink: anytype, d: Definition) void {
    sink.bytes(&[_]u8{@intCast(domain.len)});
    sink.bytes(domain);
    sink.bytes(&[_]u8{alg_sha256});
    sink.bytes(&d.space_id);
    sink.bytes(&[_]u8{ @intFromEnum(d.budget_class), @intFromEnum(d.retention) });
    if (d.retention == .retained) {
        sink.int(u16, @intCast(d.locator.len));
        sink.bytes(d.locator);
    }
    sink.int(u64, d.seed);
    sink.bytes(&[_]u8{ @intFromEnum(d.default_class), d.default_delta_log2, @intFromBool(d.q8) });
    if (d.bits) |b| {
        sink.bytes(&[_]u8{ 1, @intFromEnum(b.layout) });
        sink.int(u16, b.block_count);
        for (b.block_sizes[0..b.block_count]) |s| sink.int(u32, s);
        sink.bytes(&[_]u8{ b.planes, b.level_count });
        for (b.levels[0..b.level_count]) |l| {
            sink.int(u32, l.prefix);
            sink.bytes(&[_]u8{l.planes});
        }
    } else sink.bytes(&[_]u8{0});
    if (d.graph) |g| {
        sink.bytes(&[_]u8{1});
        sink.int(u16, g.r);
        sink.int(u16, g.l_build);
        sink.int(u16, g.alpha_num);
        sink.int(u16, g.alpha_den);
        sink.int(u32, g.min_rows);
    } else sink.bytes(&[_]u8{0});
    sink.bytes(&[_]u8{d.query.b_q});
    sink.int(u16, d.query.l_search);
    sink.int(u16, d.query.gamma_num);
    sink.int(u16, d.query.gamma_den);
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

/// Write the canonical record into `out`; an invalid definition or a short buffer is a typed
/// refusal and `out` is untouched.
pub fn encode(d: Definition, out: []u8) Error![]u8 {
    const len = try encodedLen(d);
    if (out.len < len) return error.Truncated;
    var sink: BufferSink = .{ .out = out[0..len] };
    emit(&sink, d);
    std.debug.assert(sink.at == len);
    return out[0..len];
}

const Reader = struct {
    bytes: []const u8,
    at: usize = 0,
    fn take(self: *Reader, n: usize) Error![]const u8 {
        if (self.bytes.len - self.at < n) return error.Truncated;
        const s = self.bytes[self.at..][0..n];
        self.at += n;
        return s;
    }
    fn u8_(self: *Reader) Error!u8 {
        return (try self.take(1))[0];
    }
    fn int(self: *Reader, comptime T: type) Error!T {
        return std.mem.readInt(T, (try self.take(@sizeOf(T)))[0..@sizeOf(T)], .little);
    }
};

/// The enum value whose code is `raw`, or UnknownCode.
fn enumCode(comptime E: type, raw: u8) Error!E {
    inline for (@typeInfo(E).@"enum".fields) |field| if (raw == field.value) return @enumFromInt(raw);
    return error.UnknownCode;
}

fn flag(raw: u8) Error!bool {
    return switch (raw) {
        0 => false,
        1 => true,
        else => error.UnknownCode,
    };
}

/// Strict canonical decode of exactly one record. Never returns a partial result.
pub fn decode(bytes: []const u8) Error!Definition {
    var r: Reader = .{ .bytes = bytes };
    if ((try r.u8_()) != domain.len) return error.WrongDomain;
    if (!std.mem.eql(u8, try r.take(domain.len), domain)) return error.WrongDomain;
    if ((try r.u8_()) != alg_sha256) return error.WrongAlg;
    var d: Definition = undefined;
    @memcpy(&d.space_id, try r.take(space_id_bytes));
    d.budget_class = try enumCode(BudgetClass, try r.u8_());
    d.retention = try enumCode(Retention, try r.u8_());
    d.locator = bytes[r.at..r.at];
    if (d.retention == .retained) d.locator = try r.take(try r.int(u16));
    d.seed = try r.int(u64);
    d.default_class = try enumCode(AnswerClass, try r.u8_());
    d.default_delta_log2 = try r.u8_();
    d.q8 = try flag(try r.u8_());
    if (try flag(try r.u8_())) {
        var b: Bits = undefined;
        b.layout = try enumCode(Layout, try r.u8_());
        b.block_count = try r.int(u16);
        if (b.block_count > max_blocks) return error.NonCanonical;
        @memset(&b.block_sizes, 0);
        for (0..b.block_count) |i| b.block_sizes[i] = try r.int(u32);
        b.planes = try r.u8_();
        b.level_count = try r.u8_();
        if (b.level_count < 1 or b.level_count > max_levels) return error.NonCanonical;
        @memset(&b.levels, .{ .prefix = 0, .planes = 0 });
        for (0..b.level_count) |i| b.levels[i] = .{ .prefix = try r.int(u32), .planes = try r.u8_() };
        d.bits = b;
    } else d.bits = null;
    if (try flag(try r.u8_())) {
        d.graph = .{
            .r = try r.int(u16),
            .l_build = try r.int(u16),
            .alpha_num = try r.int(u16),
            .alpha_den = try r.int(u16),
            .min_rows = try r.int(u32),
        };
    } else d.graph = null;
    d.query = .{ .b_q = try r.u8_(), .l_search = try r.int(u16), .gamma_num = try r.int(u16), .gamma_den = try r.int(u16) };
    if (r.at != bytes.len) return error.TrailingByte;
    try validate(d);
    return d;
}

/// definition_id = alg_id (1) || SHA-256(canonical record).
pub fn definitionId(d: Definition) Error!DefinitionId {
    var buf: [max_encoding_bytes]u8 = undefined;
    const rec = try encode(d, &buf);
    var out: DefinitionId = undefined;
    out[0] = alg_sha256;
    Sha256.hash(rec, out[1..], .{});
    return out;
}

/// Field-wise equality (locator by bytes, only the meaningful block and level entries).
pub fn eql(a: Definition, b: Definition) bool {
    if (!std.mem.eql(u8, &a.space_id, &b.space_id) or !std.mem.eql(u8, a.locator, b.locator)) return false;
    if (a.budget_class != b.budget_class or a.retention != b.retention or a.seed != b.seed) return false;
    if (a.default_class != b.default_class or a.default_delta_log2 != b.default_delta_log2 or a.q8 != b.q8) return false;
    if (!std.meta.eql(a.graph, b.graph) or !std.meta.eql(a.query, b.query)) return false;
    if ((a.bits == null) != (b.bits == null)) return false;
    if (a.bits) |x| {
        const y = b.bits.?;
        if (x.layout != y.layout or x.block_count != y.block_count or x.planes != y.planes or x.level_count != y.level_count) return false;
        if (!std.mem.eql(u32, x.block_sizes[0..x.block_count], y.block_sizes[0..y.block_count])) return false;
        for (x.levels[0..x.level_count], y.levels[0..y.level_count]) |p, q| if (!std.meta.eql(p, q)) return false;
    }
    return true;
}
