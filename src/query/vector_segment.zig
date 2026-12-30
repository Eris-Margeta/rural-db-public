//! V-SEGMENT-FORMAT r1: pure encode, decode and validate of a persisted HNSW graph segment (BACKLOG unit
//! V-SEGMENT-FORMAT, claimed by Bot04 under ROOT-20261011T0115; VECTOR-DECISIONS D6.2, D6.4, D9.5,
//! D10.1-D10.3, sha256 1ac6571e...). No builder, no I/O, no allocation; imports std and V-DIGEST r2.
//!
//! Layout (all integers little-endian; PROPOSED-DEFAULT AD-S1..AD-S9, see the MANIFEST):
//!   u8 domain length (22) | "rural.vector-segment/1" | u8 alg_id (1 = SHA-256)
//!   space_id 33 B (V-SPACE-DESC, alg_id first) | definition_id 33 B (V-P7-DEF, alg_id first)
//!   le32 quant_rule (0 none, 1 int8 v1; D6.4) | le32 builder_version (= V-DIGEST builder_version 1)
//!   le64 seed (non-zero; the V-P7-DEF HNSW seed) | u8 metric (0 dot, 1 cosine, 2 squared_l2)
//!   le32 dimension (1..256) | le32 coordinate codec version (1) | le16 model length (0..255) | model
//!   le32 node count (1..4096) | le16 entry | u8 max_level (< 4) | u8 digest mode (1 topology, 2 content)
//!   node table, in insertion order = strictly ascending id bytes (D6.2):
//!     per node: le16 id length (1..160) | id | le64 revision | u8 level (< 4)
//!   edge table, per node in the same order, per layer 0..level: u8 degree (<= 16 on layer 0, <= 8 above)
//!     then degree x le16 target
//!   coordinate table (digest mode 2 only): node-major n x dimension le32 f32 bit patterns, all finite
//!   V-DIGEST /2 value of the graph above (33 B, alg_id first; D6.2 "each segment carries", D9.5)
//!   and nothing after it.
//! Structural rules: max_level = the greatest level and the entry node is on it; edge targets are < n,
//! not the node itself, on the edge's layer (target level >= layer), and unique within one list.
//! decode() recomputes the V-DIGEST /2 value and refuses a mismatch (DigestMismatch). Equality of
//! segment identity is defined only for equal (domain, alg_id) (D10.3).
//! Refusal precedence = field order: the first field that fails decides. Unknown versions (another
//! "rural.vector-segment/" domain, alg_id, builder_version, quant_rule, codec version, the alg_id of
//! space_id, definition_id or the digest) -> UnsupportedVersion; any other malformed, truncated or
//! trailing byte -> InvalidSegment; caller buffers too small -> BufferTooSmall (checked when the
//! count is read).
//! Fixtures are PROVISIONAL (Bot04 vsg_oracle.py; digests equal Bot05 VD-FIXTURES-r1 D1/D2).
//! Bot04. Patch only; not compiled by its author (ast-check only).

const std = @import("std");
const vd = @import("hnsw_graph_digest.zig");

pub const domain = "rural.vector-segment/1";
const domain_prefix = "rural.vector-segment/";
pub const alg_sha256: u8 = 1;
pub const quant_rule_none: u32 = 0;
pub const quant_rule_int8_v1: u32 = 1;
pub const builder_version: u32 = vd.builder_version;
pub const coord_codec_version: u32 = 1;
pub const model_max: usize = 255;
pub const nodes_max: usize = vd.nodes_max;
pub const dimension_max: usize = vd.dimension_max;
pub const id_max: usize = vd.id_max;
pub const layers: usize = vd.layers;
pub const edge_slots: usize = 16 + 8 * (layers - 1);

pub const Id = [33]u8;
pub const Digest = vd.Digest;
pub const Mode = vd.Mode;

pub const header_min_bytes: usize = 1 + domain.len + 1 + 33 + 33 + 4 + 4 + 8 + 1 + 4 + 4 + 2 + 4 + 2 + 1 + 1;
pub const header_max_bytes: usize = header_min_bytes + model_max;
pub const max_encoding_bytes: usize = header_max_bytes + nodes_max * (2 + id_max + 8 + 1) + nodes_max * (layers + 2 * edge_slots) +
    nodes_max * dimension_max * 4 + @sizeOf(Digest);

comptime {
    std.debug.assert(domain.len == 22);
    std.debug.assert(header_min_bytes == 125 and header_max_bytes == 380);
    std.debug.assert(max_encoding_bytes == 5239197);
    std.debug.assert(edge_slots == 40);
}

pub const Error = error{ InvalidSegment, UnsupportedVersion, DigestMismatch, BufferTooSmall };

/// One node, in the hnsw_counted_codec.Node shape that V-DIGEST reads (edges at 0, 16, 24, 32).
pub const Node = struct {
    id: []const u8,
    revision: u64,
    level: u8,
    degrees: [layers]u8 = .{ 0, 0, 0, 0 },
    edges: [edge_slots]u16 = [_]u16{0} ** edge_slots,
};

pub const Segment = struct {
    space_id: Id,
    definition_id: Id,
    quant_rule: u32,
    seed: u64,
    metric: u8,
    dimension: u32,
    model: []const u8 = "",
    entry: u16,
    max_level: u8,
    mode: Mode,
    nodes: []const Node,
    /// Node-major n x dimension; required in content mode, empty in topology mode.
    coordinates: []const f32 = &.{},
};

pub const Decoded = struct { segment: Segment, digest: Digest };

fn start(layer: usize) usize {
    return if (layer == 0) 0 else 16 + (layer - 1) * 8;
}
fn cap(layer: usize) usize {
    return if (layer == 0) 16 else 8;
}

fn checkHeader(s: Segment) Error!void {
    if (s.space_id[0] != alg_sha256 or s.definition_id[0] != alg_sha256) return error.UnsupportedVersion;
    if (s.quant_rule != quant_rule_none and s.quant_rule != quant_rule_int8_v1) return error.UnsupportedVersion;
    if (s.seed == 0 or s.metric > 2) return error.InvalidSegment;
    if (s.dimension == 0 or s.dimension > dimension_max) return error.InvalidSegment;
    if (s.model.len > model_max) return error.InvalidSegment;
}

fn checkNode(nodes: []const Node, i: usize) Error!void {
    const x = nodes[i];
    if (x.id.len == 0 or x.id.len > id_max or x.level >= layers) return error.InvalidSegment;
    if (i > 0 and !std.mem.lessThan(u8, nodes[i - 1].id, x.id)) return error.InvalidSegment;
}

fn checkLevels(nodes: []const Node, entry: u16, max_level: u8) Error!void {
    var top: u8 = 0;
    for (nodes) |x| top = @max(top, x.level);
    if (top != max_level or nodes[entry].level != max_level) return error.InvalidSegment;
}

fn checkEdges(nodes: []const Node, i: usize) Error!void {
    const x = nodes[i];
    for (0..layers) |layer| {
        const d = x.degrees[layer];
        if (layer > x.level) {
            if (d != 0) return error.InvalidSegment;
            continue;
        }
        if (d > cap(layer)) return error.InvalidSegment;
        const list = x.edges[start(layer)..][0..d];
        for (list, 0..) |t, j| {
            if (t >= nodes.len or t == i or nodes[t].level < layer) return error.InvalidSegment;
            if (std.mem.indexOfScalar(u16, list[0..j], t) != null) return error.InvalidSegment;
        }
    }
}

fn checkCoordinates(s: Segment) Error!void {
    if (s.mode == .topology) {
        if (s.coordinates.len != 0) return error.InvalidSegment;
        return;
    }
    if (s.coordinates.len != s.nodes.len * s.dimension) return error.InvalidSegment;
    for (s.coordinates) |c| if (!std.math.isFinite(c)) return error.InvalidSegment;
}

/// Every rule decode() enforces, on an in-memory segment (encode runs it first).
pub fn validate(s: Segment) Error!void {
    try checkHeader(s);
    if (s.nodes.len == 0 or s.nodes.len > nodes_max) return error.InvalidSegment;
    if (s.entry >= s.nodes.len or s.max_level >= layers) return error.InvalidSegment;
    for (0..s.nodes.len) |i| try checkNode(s.nodes, i);
    try checkLevels(s.nodes, s.entry, s.max_level);
    for (0..s.nodes.len) |i| try checkEdges(s.nodes, i);
    try checkCoordinates(s);
}

/// The V-DIGEST /2 value the segment must carry (mode = s.mode).
pub fn digestOf(s: Segment) Error!Digest {
    try validate(s);
    return vd.compute(s.mode, .{
        .metric = s.metric,
        .dimension = s.dimension,
        .coord_codec_version = coord_codec_version,
        .seed = s.seed,
        .entry = s.entry,
        .max_level = s.max_level,
        .model = s.model,
    }, s.nodes, if (s.mode == .content) s.coordinates else &.{}) catch error.InvalidSegment;
}

pub fn encodedLen(s: Segment) Error!usize {
    try validate(s);
    var n: usize = header_min_bytes + s.model.len + @sizeOf(Digest);
    for (s.nodes) |x| {
        n += 2 + x.id.len + 8 + 1;
        for (0..@as(usize, x.level) + 1) |layer| n += 1 + 2 * @as(usize, x.degrees[layer]);
    }
    if (s.mode == .content) n += 4 * s.coordinates.len;
    return n;
}

/// Canonical bytes into `out`; returns the written prefix.
pub fn encode(s: Segment, out: []u8) Error![]u8 {
    const n = try encodedLen(s);
    if (out.len < n) return error.BufferTooSmall;
    const digest = try digestOf(s);
    var w: Writer = .{ .out = out };
    w.byte(domain.len);
    w.bytes(domain);
    w.byte(alg_sha256);
    w.bytes(&s.space_id);
    w.bytes(&s.definition_id);
    w.int(u32, s.quant_rule);
    w.int(u32, builder_version);
    w.int(u64, s.seed);
    w.byte(s.metric);
    w.int(u32, s.dimension);
    w.int(u32, coord_codec_version);
    w.int(u16, @intCast(s.model.len));
    w.bytes(s.model);
    w.int(u32, @intCast(s.nodes.len));
    w.int(u16, s.entry);
    w.byte(s.max_level);
    w.byte(@intFromEnum(s.mode));
    for (s.nodes) |x| {
        w.int(u16, @intCast(x.id.len));
        w.bytes(x.id);
        w.int(u64, x.revision);
        w.byte(x.level);
    }
    for (s.nodes) |x| {
        for (0..@as(usize, x.level) + 1) |layer| {
            const d = x.degrees[layer];
            w.byte(d);
            for (x.edges[start(layer)..][0..d]) |t| w.int(u16, t);
        }
    }
    if (s.mode == .content) {
        for (s.coordinates) |c| w.int(u32, @bitCast(c));
    }
    w.bytes(&digest);
    std.debug.assert(w.pos == n);
    return out[0..n];
}

/// Strict decode. Node ids and the model slice point into `bytes`; nodes go to `nodes_buf` and
/// coordinates (content mode) to `coords_buf`. Recomputes the V-DIGEST /2 value.
pub fn decode(bytes: []const u8, nodes_buf: []Node, coords_buf: []f32) Error!Decoded {
    var r: Reader = .{ .in = bytes };
    const dl = try r.byte();
    const dom = try r.take(dl);
    if (!std.mem.eql(u8, dom, domain)) {
        return if (std.mem.startsWith(u8, dom, domain_prefix)) error.UnsupportedVersion else error.InvalidSegment;
    }
    if (try r.byte() != alg_sha256) return error.UnsupportedVersion;
    const space_id = (try r.take(33))[0..33].*;
    const definition_id = (try r.take(33))[0..33].*;
    if (space_id[0] != alg_sha256 or definition_id[0] != alg_sha256) return error.UnsupportedVersion;
    const quant_rule = try r.int(u32);
    if (quant_rule != quant_rule_none and quant_rule != quant_rule_int8_v1) return error.UnsupportedVersion;
    if (try r.int(u32) != builder_version) return error.UnsupportedVersion;
    const seed = try r.int(u64);
    if (seed == 0) return error.InvalidSegment;
    const metric = try r.byte();
    if (metric > 2) return error.InvalidSegment;
    const dimension = try r.int(u32);
    if (dimension == 0 or dimension > dimension_max) return error.InvalidSegment;
    if (try r.int(u32) != coord_codec_version) return error.UnsupportedVersion;
    const model_len = try r.int(u16);
    if (model_len > model_max) return error.InvalidSegment;
    const model = try r.take(model_len);
    const n = try r.int(u32);
    if (n == 0 or n > nodes_max) return error.InvalidSegment;
    if (n > nodes_buf.len) return error.BufferTooSmall;
    const entry = try r.int(u16);
    const max_level = try r.byte();
    const mode_byte = try r.byte();
    if (entry >= n or max_level >= layers or (mode_byte != 1 and mode_byte != 2)) return error.InvalidSegment;
    const mode: Mode = @enumFromInt(mode_byte);
    const nodes = nodes_buf[0..n];
    for (nodes, 0..) |*x, i| {
        const il = try r.int(u16);
        if (il == 0 or il > id_max) return error.InvalidSegment;
        const id = try r.take(il);
        const revision = try r.int(u64);
        const level = try r.byte();
        x.* = .{ .id = id, .revision = revision, .level = level };
        try checkNode(nodes, i);
    }
    try checkLevels(nodes, entry, max_level);
    for (nodes, 0..) |*x, i| {
        for (0..@as(usize, x.level) + 1) |layer| {
            const d = try r.byte();
            if (d > cap(layer)) return error.InvalidSegment;
            x.degrees[layer] = d;
            for (x.edges[start(layer)..][0..d]) |*t| t.* = try r.int(u16);
        }
        try checkEdges(nodes, i);
    }
    var coordinates: []const f32 = &.{};
    if (mode == .content) {
        const count = @as(usize, n) * dimension;
        if (count > coords_buf.len) return error.BufferTooSmall;
        for (coords_buf[0..count]) |*c| {
            c.* = @bitCast(try r.int(u32));
            if (!std.math.isFinite(c.*)) return error.InvalidSegment;
        }
        coordinates = coords_buf[0..count];
    }
    const digest = (try r.take(@sizeOf(Digest)))[0..@sizeOf(Digest)].*;
    if (digest[0] != alg_sha256) return error.UnsupportedVersion;
    if (r.pos != bytes.len) return error.InvalidSegment;
    const s: Segment = .{
        .space_id = space_id,
        .definition_id = definition_id,
        .quant_rule = quant_rule,
        .seed = seed,
        .metric = metric,
        .dimension = dimension,
        .model = model,
        .entry = entry,
        .max_level = max_level,
        .mode = mode,
        .nodes = nodes,
        .coordinates = coordinates,
    };
    const want = try digestOf(s);
    if (!vd.eql(want, digest)) return error.DigestMismatch;
    return .{ .segment = s, .digest = digest };
}

/// Segment identity equality: only for equal (domain, alg_id) (D10.3); this module has one of each.
pub fn eqlDigest(a: Digest, b: Digest) bool {
    return vd.eql(a, b);
}

const Writer = struct {
    out: []u8,
    pos: usize = 0,

    fn bytes(w: *Writer, data: []const u8) void {
        @memcpy(w.out[w.pos..][0..data.len], data);
        w.pos += data.len;
    }
    fn byte(w: *Writer, v: u8) void {
        w.out[w.pos] = v;
        w.pos += 1;
    }
    fn int(w: *Writer, comptime T: type, v: T) void {
        std.mem.writeInt(T, w.out[w.pos..][0..@sizeOf(T)], v, .little);
        w.pos += @sizeOf(T);
    }
};

const Reader = struct {
    in: []const u8,
    pos: usize = 0,

    fn take(r: *Reader, n: usize) Error![]const u8 {
        if (n > r.in.len - r.pos) return error.InvalidSegment;
        const s = r.in[r.pos..][0..n];
        r.pos += n;
        return s;
    }
    fn byte(r: *Reader) Error!u8 {
        return (try r.take(1))[0];
    }
    fn int(r: *Reader, comptime T: type) Error!T {
        return std.mem.readInt(T, (try r.take(@sizeOf(T)))[0..@sizeOf(T)], .little);
    }
};
