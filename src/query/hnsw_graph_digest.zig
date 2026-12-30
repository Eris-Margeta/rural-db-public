//! V-DIGEST r2 (domain /2): peer-comparable content digest of a counted HNSW graph. Unit V-DIGEST,
//! lease ROOT-20261010T2129; spec research/vector-research/V-DIGEST-spec.md as restated for /2 per
//! ROOT-20261010T2137 (sha256 ea04e6e8...; A1 first adopted at 8587ba7c...),
//! section 2 plus amendment A1 as ADOPTED by ROOT-20261010T2131b: domain "rural.vector-graph-digest/2"
//! (27 bytes), u8 alg_id inserted in the preimage right after the mode byte, and the published
//! value is u8 alg_id || digest bytes. alg_id 1 = SHA-256 (32 bytes); other ids only by ruling.
//! Equality is defined only between values with the same domain and the same alg_id.
//! Canonical text form (ROOT-2137 VD-OQ1, spec VD-A1): exactly 66 lowercase hex characters of the
//! 33-byte value, alg_id byte first ("01..." for SHA-256); comparison uses the 33-byte form (`eql`).
//! A 64-character raw SHA-256, uppercase hex, or any alg_id other than 1 is malformed (`parseText`).
//!
//! Value = alg_id || SHA-256(preimage). The preimage covers the graph shape (params, builder_version,
//! metric, dimension, coordinate codec, model id, seed, ids, revisions, levels, ordered
//! adjacency, entry) and, in mode 2, the f32 coordinate bit patterns (-0.0 distinct from +0.0).
//! It deliberately EXCLUDES every v.Binding identity/state field (store_id, incarnation,
//! root_digest, branch_id, snapshot, policy_epoch, space, generation) and the filter digest,
//! so two peers that built the identical graph get the same D.
//!
//! Rules (spec section 3): never compared instead of a binding or filter (R1); never written into
//! the codec header (R2); grants nothing (R3); a peer never installs a remote graph because
//! digests match (R4). Exposed in records and logs only, not on the wire (ROOT-2129 Q5).
//!
//! Pure: no IO, no allocation (one streaming Sha256). Imports only std; inputs are duck-typed
//! so this file has no dependency on the builder/codec modules: `nodes` is a slice of
//! structs with fields id, revision, level, degrees[4], edges[40] (hnsw_counted_codec.Node),
//! and `ofGraph` reads hnsw_counted_builder.Graph's header, nodes and borrow.owner.coordinates.
//! Not wired into any slot or wire path (ROOT-2129 Q3).
const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;

/// Domain tag, u8-length-prefixed in the preimage. Bumped /1 -> /2 by A1 (ROOT-2131b);
/// its length (27) is computed from the string, never hard-coded.
pub const domain = "rural.vector-graph-digest/2";
comptime {
    if (domain.len != 27) @compileError("rural.vector-graph-digest/2 is 27 bytes; length byte must follow the string");
}
/// A1 hash-algorithm id. 1 = SHA-256 (32-byte digest). Further ids are assigned only by ruling.
pub const alg_sha256: u8 = 1;
/// Counted profile (hnsw_counted_codec.zig:37 b[12]=2).
pub const profile: u8 = 2;
/// Codec layout version ("RURHC002", hnsw_counted_codec.zig:37).
pub const codec_layout_version: u32 = 2;
/// Bump on ANY change to levelFor (hnsw.zig:88-98), addNode/prune/insert/before
/// (hnsw_counted_builder.zig:49-75) or the entry rule (:87).
pub const builder_version: u32 = 1;
pub const cap_layer0: u8 = 16;
pub const cap_upper: u8 = 8;
pub const layers: u8 = 4;
pub const nodes_max: usize = 4096;
pub const dimension_max: usize = 256;
pub const id_max: usize = 160;
/// The model field is le16-length-prefixed; reserved EMPTY until V-P7 (ROOT-2129 Q5).
pub const model_max: usize = std.math.maxInt(u16);

pub const Mode = enum(u8) { topology = 1, content = 2 };
pub const Error = error{InvalidInput};
/// Published form (A1): u8 alg_id || 32 SHA-256 bytes.
pub const Digest = [1 + Sha256.digest_length]u8;
/// Canonical text length: 2 x 33 lowercase hex characters (ROOT-2137 VD-OQ1).
pub const text_len: usize = 2 * @sizeOf(Digest);
pub const Text = [text_len]u8;

/// Canonical text form: 66 lowercase hex characters, alg_id byte first.
pub fn toText(digest: Digest) Text {
    return std.fmt.bytesToHex(digest, .lower);
}

/// Parse the canonical text form. Exactly 66 characters of [0-9a-f], and the alg_id byte must
/// be 1 (SHA-256); anything else (a 64-char raw hash, uppercase, another alg_id) is InvalidInput.
pub fn parseText(text: []const u8) Error!Digest {
    if (text.len != text_len) return error.InvalidInput;
    for (text) |ch| if (!((ch >= '0' and ch <= '9') or (ch >= 'a' and ch <= 'f'))) return error.InvalidInput;
    var out: Digest = undefined;
    _ = std.fmt.hexToBytes(&out, text) catch return error.InvalidInput;
    if (out[0] != alg_sha256) return error.InvalidInput;
    return out;
}

/// Equality on the 33-byte form: the alg_id byte is compared too, so values under different
/// algorithms never compare equal even when the trailing 32 bytes match (D10.3).
pub fn eql(a: Digest, b: Digest) bool {
    return std.mem.eql(u8, &a, &b);
}

pub const Params = struct {
    /// 0 dot, 1 cosine, 2 squared_l2 (hnsw_counted_codec.zig:38).
    metric: u8,
    dimension: usize,
    /// exact_f32_codec_version (canonical_value.zig:161), taken from the binding.
    coord_codec_version: u32,
    seed: u64,
    entry: u16,
    max_level: u8,
    model: []const u8 = "",
};

/// Map a vector_search.Metric value to its codec byte without importing vector_search.
pub fn metricCode(metric: anytype) Error!u8 {
    const name = @tagName(metric);
    if (std.mem.eql(u8, name, "dot")) return 0;
    if (std.mem.eql(u8, name, "cosine")) return 1;
    if (std.mem.eql(u8, name, "squared_l2")) return 2;
    return error.InvalidInput;
}

fn start(layer: usize) usize {
    return if (layer == 0) 0 else 16 + (layer - 1) * 8;
}
fn capacity(layer: usize) usize {
    return if (layer == 0) cap_layer0 else cap_upper;
}

const Writer = struct {
    hash: Sha256,
    fn bytes(self: *Writer, data: []const u8) void {
        self.hash.update(data);
    }
    fn byte(self: *Writer, value: u8) void {
        self.hash.update(&[_]u8{value});
    }
    fn int(self: *Writer, comptime T: type, value: T) void {
        var buffer: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &buffer, value, .little);
        self.hash.update(&buffer);
    }
};

/// V-DIGEST /2 over explicit parts. `nodes` in stored order (strictly ascending id bytes, checked);
/// `coordinates` is node-major n*dimension f32 in the same order (ignored in mode 1).
pub fn compute(mode: Mode, params: Params, nodes: anytype, coordinates: []const f32) Error!Digest {
    const n = nodes.len;
    if (n == 0 or n > nodes_max) return error.InvalidInput;
    if (params.dimension == 0 or params.dimension > dimension_max or params.metric > 2 or params.seed == 0) return error.InvalidInput;
    if (params.entry >= n or params.max_level >= layers or params.model.len > model_max) return error.InvalidInput;
    if (mode == .content and coordinates.len != n * params.dimension) return error.InvalidInput;
    for (nodes, 0..) |node, i| {
        if (node.id.len == 0 or node.id.len > id_max or node.level >= layers) return error.InvalidInput;
        // Stored order: strictly ascending id bytes (spec section 2); refuses reordering and duplicates.
        if (i > 0 and !std.mem.lessThan(u8, nodes[i - 1].id, node.id)) return error.InvalidInput;
        for (0..@as(usize, node.level) + 1) |layer| {
            const degree = node.degrees[layer];
            if (degree > capacity(layer)) return error.InvalidInput;
            for (node.edges[start(layer)..][0..degree]) |edge| if (edge >= n) return error.InvalidInput;
        }
    }

    var w: Writer = .{ .hash = Sha256.init(.{}) };
    w.byte(@intCast(domain.len));
    w.bytes(domain);
    w.byte(@intFromEnum(mode));
    w.byte(alg_sha256);
    w.byte(profile);
    w.int(u32, codec_layout_version);
    w.int(u32, builder_version);
    w.byte(cap_layer0);
    w.byte(cap_upper);
    w.byte(layers);
    w.byte(params.metric);
    w.int(u32, @intCast(params.dimension));
    w.int(u32, params.coord_codec_version);
    w.int(u16, @intCast(params.model.len));
    w.bytes(params.model);
    w.int(u64, params.seed);
    w.int(u32, @intCast(n));
    w.int(u32, params.entry);
    w.byte(params.max_level);
    for (nodes) |node| {
        w.int(u16, @intCast(node.id.len));
        w.bytes(node.id);
        w.int(u64, node.revision);
        w.byte(node.level);
        for (0..@as(usize, node.level) + 1) |layer| {
            const degree = node.degrees[layer];
            w.byte(degree);
            for (node.edges[start(layer)..][0..degree]) |edge| w.int(u16, edge);
        }
    }
    if (mode == .content) {
        for (coordinates) |x| w.int(u32, @as(u32, @bitCast(x)));
    }
    var out: Digest = undefined;
    out[0] = alg_sha256;
    w.hash.final(out[1..]);
    return out;
}

/// V-DIGEST /2 of an installed hnsw_counted_builder.Graph and its Snapshot coordinates.
/// The caller holds whatever gate protects the graph (spec R5); nothing is read through
/// Borrow.getInto, so no read counters move.
pub fn ofGraph(mode: Mode, graph: anytype, model: []const u8) Error!Digest {
    const header = graph.header;
    const owner = graph.borrow.owner;
    return compute(mode, .{
        .metric = try metricCode(header.binding.metric),
        .dimension = header.binding.dimension,
        .coord_codec_version = header.binding.codec_version,
        .seed = header.seed,
        .entry = header.entry,
        .max_level = header.max_level,
        .model = model,
    }, graph.nodes, owner.coordinates);
}
