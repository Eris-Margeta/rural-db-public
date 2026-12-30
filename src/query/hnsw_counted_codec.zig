//! Pure profile-2 byte codec. Borrowed IDs/views expire with caller bytes.
//! No coordinates, source authority, allocation, IO or profile activation.
const std = @import("std");
const v = @import("vector_search.zig");
const h = @import("hnsw.zig");
pub const header_bytes = 256;
pub const node_bytes = 256;
pub const nodes_max = 4096;
pub const Error = error{ InvalidCount, InvalidHeader, InvalidNode, InvalidEncoding, BufferTooSmall, Overflow };
pub const Header = struct { binding: v.Binding, filter_digest: [32]u8, seed: u64, node_count: u16, entry: u16, max_level: u8 };
pub const Node = struct { id: []const u8, revision: u64, level: u8, degrees: [4]u8, edges: [40]u16 };
pub const View = struct {
    header: Header,
    bytes: []const u8,
    pub fn node(self: View, index: u16) Error!Node {
        if (index >= self.header.node_count) return error.InvalidNode;
        const offset = header_bytes + @as(usize, index) * node_bytes;
        return decodeNode(self.bytes[offset..][0..node_bytes], index, self.header.node_count);
    }
};
fn count(n: usize) Error!void {
    if (n == 0 or n > nodes_max) return error.InvalidCount;
}
pub fn encodedLen(n: usize) Error!usize {
    try count(n);
    const payload = std.math.mul(usize, n, node_bytes) catch return error.Overflow;
    return std.math.add(usize, payload, header_bytes + 32) catch error.Overflow;
}
fn binding(b: v.Binding) Error!void {
    if (std.mem.allEqual(u8, &b.store_id, 0) or std.mem.allEqual(u8, &b.incarnation, 0) or std.mem.allEqual(u8, &b.root_digest, 0) or b.branch_id == 0 or b.policy_epoch == 0 or b.space == 0 or b.generation == 0 or b.dimension == 0 or b.dimension > 256 or b.codec_version != @import("../model/canonical_value.zig").exact_f32_codec_version) return error.InvalidHeader;
}
fn headerValid(x: Header) Error!void {
    try count(x.node_count);
    try binding(x.binding);
    if (x.entry >= x.node_count or x.max_level > 3 or x.seed == 0 or std.mem.allEqual(u8, &x.filter_digest, 0)) return error.InvalidHeader;
}
fn put64(bytes: []u8, offset: usize, value: u64) void {
    std.mem.writeInt(u64, bytes[offset..][0..8], value, .little);
}
fn get64(bytes: []const u8, offset: usize) u64 {
    return std.mem.readInt(u64, bytes[offset..][0..8], .little);
}
pub fn encodeHeader(x: Header) Error![256]u8 {
    try headerValid(x);
    var b = [_]u8{0} ** 256;
    @memcpy(b[0..8], "RURHC002");
    std.mem.writeInt(u32, b[8..12], 2, .little);
    b[12] = 2;
    b[13] = switch (x.binding.metric) {
        .dot => 0,
        .cosine => 1,
        .squared_l2 => 2,
    };
    std.mem.writeInt(u16, b[14..16], @intCast(x.binding.dimension), .little);
    @memcpy(b[16..32], &x.binding.store_id);
    @memcpy(b[32..48], &x.binding.incarnation);
    @memcpy(b[48..80], &x.binding.root_digest);
    put64(&b, 80, x.binding.branch_id);
    put64(&b, 88, x.binding.snapshot);
    put64(&b, 96, x.binding.policy_epoch);
    put64(&b, 104, x.binding.space);
    put64(&b, 112, x.binding.generation);
    std.mem.writeInt(u32, b[120..124], x.binding.codec_version, .little);
    put64(&b, 124, x.seed);
    std.mem.writeInt(u16, b[132..134], x.node_count, .little);
    std.mem.writeInt(u16, b[134..136], x.entry, .little);
    b[136] = x.max_level;
    b[137] = 16;
    b[138] = 8;
    b[139] = 4;
    std.mem.writeInt(u16, b[140..142], 32, .little);
    @memcpy(b[144..176], &x.filter_digest);
    return b;
}
pub fn decodeHeader(b: []const u8) Error!Header {
    if (b.len != 256 or !std.mem.eql(u8, b[0..8], "RURHC002") or std.mem.readInt(u32, b[8..12], .little) != 2 or b[12] != 2 or b[137] != 16 or b[138] != 8 or b[139] != 4 or std.mem.readInt(u16, b[140..142], .little) != 32 or !std.mem.allEqual(u8, b[142..144], 0) or !std.mem.allEqual(u8, b[176..256], 0)) return error.InvalidHeader;
    const metric: v.Metric = switch (b[13]) {
        0 => .dot,
        1 => .cosine,
        2 => .squared_l2,
        else => return error.InvalidHeader,
    };
    var x: Header = .{ .binding = .{ .store_id = undefined, .incarnation = undefined, .root_digest = undefined, .branch_id = get64(b, 80), .snapshot = get64(b, 88), .policy_epoch = get64(b, 96), .space = get64(b, 104), .generation = get64(b, 112), .dimension = std.mem.readInt(u16, b[14..16], .little), .metric = metric, .codec_version = std.mem.readInt(u32, b[120..124], .little) }, .filter_digest = undefined, .seed = get64(b, 124), .node_count = std.mem.readInt(u16, b[132..134], .little), .entry = std.mem.readInt(u16, b[134..136], .little), .max_level = b[136] };
    @memcpy(&x.binding.store_id, b[16..32]);
    @memcpy(&x.binding.incarnation, b[32..48]);
    @memcpy(&x.binding.root_digest, b[48..80]);
    @memcpy(&x.filter_digest, b[144..176]);
    try headerValid(x);
    return x;
}
fn start(layer: usize) usize {
    return if (layer == 0) 0 else 16 + (layer - 1) * 8;
}
fn capacity(layer: usize) usize {
    return if (layer == 0) 16 else 8;
}
fn nodeValid(x: Node, index: u16, n: u16) Error!void {
    try count(n);
    if (index >= n or x.id.len == 0 or x.id.len > 160 or !std.unicode.utf8ValidateSlice(x.id) or x.revision == 0 or x.level > 3) return error.InvalidNode;
    for (0..4) |layer| {
        const degree = x.degrees[layer];
        const offset = start(layer);
        if (degree > capacity(layer) or (layer > x.level and degree != 0)) return error.InvalidNode;
        for (0..capacity(layer)) |i| {
            const edge = x.edges[offset + i];
            if (i >= degree) {
                if (edge != 0) return error.InvalidNode;
                continue;
            }
            if (edge >= n or edge == index) return error.InvalidNode;
            for (x.edges[offset..][0..i]) |prior| if (prior == edge) return error.InvalidNode;
        }
    }
}
pub fn encodeNode(x: Node, index: u16, n: u16) Error![256]u8 {
    try nodeValid(x, index, n);
    var b = [_]u8{0} ** 256;
    @memcpy(b[0..x.id.len], x.id);
    std.mem.writeInt(u16, b[160..162], @intCast(x.id.len), .little);
    put64(&b, 162, x.revision);
    b[170] = x.level;
    @memcpy(b[171..175], &x.degrees);
    for (x.edges, 0..) |edge, i| std.mem.writeInt(u16, b[176 + i * 2 ..][0..2], edge, .little);
    return b;
}
pub fn decodeNode(b: []const u8, index: u16, n: u16) Error!Node {
    if (b.len != 256) return error.InvalidNode;
    const len = std.mem.readInt(u16, b[160..162], .little);
    if (len == 0 or len > 160 or b[175] != 0 or !std.mem.allEqual(u8, b[len..160], 0)) return error.InvalidNode;
    var x: Node = .{ .id = b[0..len], .revision = get64(b, 162), .level = b[170], .degrees = undefined, .edges = undefined };
    @memcpy(&x.degrees, b[171..175]);
    for (0..40) |i| x.edges[i] = std.mem.readInt(u16, b[176 + i * 2 ..][0..2], .little);
    try nodeValid(x, index, n);
    return x;
}
pub fn decode(bytes: []const u8) Error!View {
    if (bytes.len < 288) return error.InvalidEncoding;
    const x = try decodeHeader(bytes[0..256]);
    if (bytes.len != try encodedLen(x.node_count)) return error.InvalidEncoding;
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes[0 .. bytes.len - 32], &digest, .{});
    if (!std.mem.eql(u8, &digest, bytes[bytes.len - 32 ..])) return error.InvalidEncoding;
    const view: View = .{ .header = x, .bytes = bytes };
    var maximum: u8 = 0;
    for (0..x.node_count) |i| {
        const node = try view.node(@intCast(i));
        if (node.level != h.levelFor(x.seed, node.id)) return error.InvalidNode;
        maximum = @max(maximum, node.level);
        if (i > 0) {
            const prior = try view.node(@intCast(i - 1));
            if (!std.mem.lessThan(u8, prior.id, node.id)) return error.InvalidNode;
        }
        for (0..@as(usize, node.level) + 1) |layer| for (node.edges[start(layer)..][0..node.degrees[layer]]) |edge| {
            const neighbor = try view.node(edge);
            if (neighbor.level < layer) return error.InvalidNode;
        };
    }
    if (maximum != x.max_level or (try view.node(x.entry)).level != maximum) return error.InvalidNode;
    return view;
}
pub fn encode(x: Header, nodes: []const Node, out: []u8) Error![]u8 {
    if (nodes.len != x.node_count) return error.InvalidCount;
    const len = try encodedLen(nodes.len);
    if (out.len < len) return error.BufferTooSmall;
    const b = out[0..len];
    const hb = try encodeHeader(x);
    @memcpy(b[0..256], &hb);
    for (nodes, 0..) |node, i| {
        const nb = try encodeNode(node, @intCast(i), x.node_count);
        @memcpy(b[256 + i * 256 ..][0..256], &nb);
    }
    std.crypto.hash.sha2.Sha256.hash(b[0 .. len - 32], b[len - 32 ..][0..32], .{});
    _ = try decode(b);
    return b;
}

test "decode enforces the 288 byte minimum" {
    const buf: [288]u8 = [_]u8{0} ** 288;
    try std.testing.expectError(error.InvalidEncoding, decode(buf[0..287]));
    try std.testing.expectError(error.InvalidEncoding, decode(buf[0..0]));
    try std.testing.expectError(error.InvalidHeader, decode(buf[0..]));
}
