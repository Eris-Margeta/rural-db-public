//! V-DIGEST r2 /2 tests (lease ROOT-20261010T2129; A1 adopted by ROOT-20261010T2131b; text form
//! ROOT-20261010T2137 VD-OQ1). Every expected digest literal below is named *_PROVISIONAL and every
//! test embedding one says (PROVISIONAL) in its name. The marking stays until a ruling replaces it,
//! even though Bot05's VD-FIXTURES-r1.expected.json (sha256 73a56568...) and the restated spec
//! (ea04e6e8...) carry the same /2 values. PROVISIONAL (ROOT-2129 Q4 option a): derived by Bot04's independent
//! Python oracle reviews/Bot04/V-DIGEST/vd_oracle.py (output VD-ORACLE.json). That oracle reproduces the
//! spec's v1 table and v1 F1 hex byte-for-byte, then applies A1. The spec's v1 values do not apply to
//! /2. Bot05 recomputes them independently at review and confirms them or gives exact corrections.
//! Values are hex of the published form alg_id(01) || SHA-256.
//! Graphs are built through the real baseline builder via the "rural" module; the digest module is
//! imported by relative path (it imports only std).
const std = @import("std");
const r = @import("rural");
const b = r.hnsw_counted_builder;
const s = r.hnsw_counted_source;
const v = r.vector_search;
const vd = @import("hnsw_graph_digest.zig");

const base: v.Binding = .{ .store_id = .{1} ** 16, .incarnation = .{2} ** 16, .root_digest = .{3} ** 32, .branch_id = 1, .snapshot = 10, .policy_epoch = 7, .space = 1, .generation = 1, .dimension = 2, .metric = .squared_l2 };
const filter = [_]u8{4} ** 32;
/// IEEE-754 binary32 -0.0 by bit pattern, so the VD-F4 input never depends on literal folding.
const neg_zero: f32 = @bitCast(@as(u32, 0x8000_0000));

const Built = struct {
    source: s.Snapshot,
    graph: b.Graph,
    fn deinit(self: *Built) void {
        self.graph.deinit();
        self.source.close() catch unreachable;
    }
};

/// Heap-pins the Snapshot so Graph.borrow.owner stays valid.
fn build(binding: v.Binding, metric: v.Metric, seed: u64, rows: []const v.Candidate) !*Built {
    const a = std.testing.allocator;
    const out = try a.create(Built);
    errdefer a.destroy(out);
    var value = binding;
    value.metric = metric;
    out.source = try s.create(a, value, filter, rows, 4096, .{});
    errdefer out.source.close() catch unreachable;
    var work: b.Work = .{};
    out.graph = try b.build(a, &out.source, seed, .{}, 0, &work);
    return out;
}
fn destroy(x: *Built) void {
    x.deinit();
    std.testing.allocator.destroy(x);
}
fn expectHex(comptime hex: []const u8, got: vd.Digest) !void {
    var want: vd.Digest = undefined;
    _ = try std.fmt.hexToBytes(&want, hex);
    try std.testing.expectEqualSlices(u8, &want, &got);
}
fn expectPair(x: *const Built, comptime d1: []const u8, comptime d2: []const u8) !void {
    try expectHex(d1, try vd.ofGraph(.topology, &x.graph, ""));
    try expectHex(d2, try vd.ofGraph(.content, &x.graph, ""));
}

const f1 = [_]v.Candidate{ .{ .id = "a", .revision = 1, .coordinates = &.{ 0, 0 } }, .{ .id = "b", .revision = 1, .coordinates = &.{ 5, 0 } }, .{ .id = "c", .revision = 1, .coordinates = &.{ 1, 0 } } };
const F3_D1_PROVISIONAL = "011e2ae4b628ac28cb96b4a565aee3e1b849aedc93522875b24d68dec6782715b7";
const F3_D2_PROVISIONAL = "016d59520a072657d6de4dcf1db92f15d05b4dc777a6f41d1f08af20f3b25805eb";
const F4_D2_PROVISIONAL = "01db93887aac1513efba8ad43072f43afcccd02bb38679e6e018d3f908ee30ea5c";
const F5_D1_PROVISIONAL = "01d483151eb2c3e06cd171783de439fa8ed220e7ddff334e3d39162e97b821bc35";
const F5_D2_PROVISIONAL = "013f74b81e9b37da8dc61611809ac1036da89aac51d588849df82d53a40772b295";
const F6_D1_PROVISIONAL = "015aedf9cf43971fc41473f5d3d4ca24a441fd460e0e4def9c2e79338c566ce5c1";
const F6_D2_PROVISIONAL = "01c6bf4af440d4211aef80d1164d8f9ad59229bb6f0ef01b8231444b19decc69d8";
const F7_D1_PROVISIONAL = "0100a5dac56f01c6d5fbe8f9c56e502c39d8aeb1b264b387c16a18778b238c2893";
const F7_D2_PROVISIONAL = "01ce6637e53d86e7f49698faffcb4762c6b07c1a72e4e7989c361d216db0a9b597";
const F8_D1_PROVISIONAL = "014a22baa551f26a113d90169b8c1afae8a71c0b35840345e7761e8cc0d424eb3c";
const F8_D2_PROVISIONAL = "018d64ea47047df1ef37d1e57b08667dabf2fcd2f21c02326b6d0328936392bc5c";
const MODEL_D2_MODEL_X_PROVISIONAL = "01c34d5e80f5b2db3c232d2ea0527f4d148c151769cad0ed161e930768dcd3140c";
const F1_D1_PROVISIONAL = "01036d611dc96870cd9c39ce66eab61ee2d8c7241a6d99fbfec8e45fdb44b67097";
const F1_D2_PROVISIONAL = "016704a61ce24c5146d021923092a078887dc24e24d663c7e91d5760b66f5e32a3";

test "V-DIGEST constants: domain /2 is 27 bytes, alg_id 1, 33-byte published value" {
    try std.testing.expectEqualStrings("rural.vector-graph-digest/2", vd.domain);
    try std.testing.expectEqual(@as(usize, 27), vd.domain.len);
    try std.testing.expectEqual(@as(u8, 1), vd.alg_sha256);
    try std.testing.expectEqual(@as(usize, 33), @sizeOf(vd.Digest));
}

test "VD-F1 shape, digests, and mode-1 preimage (PROVISIONAL)" {
    const x = try build(base, .squared_l2, 1, &f1);
    defer destroy(x);
    const g = &x.graph;
    try std.testing.expectEqual(@as(u16, 1), g.header.entry);
    try std.testing.expectEqual(@as(u8, 1), g.header.max_level);
    for ([_]u8{ 0, 1, 0 }, g.nodes) |level, node| try std.testing.expectEqual(level, node.level);
    try std.testing.expectEqualSlices(u16, &.{ 2, 1 }, g.nodes[0].edges[0..g.nodes[0].degrees[0]]);
    try std.testing.expectEqualSlices(u16, &.{ 2, 0 }, g.nodes[1].edges[0..g.nodes[1].degrees[0]]);
    try std.testing.expectEqualSlices(u16, &.{ 0, 1 }, g.nodes[2].edges[0..g.nodes[2].degrees[0]]);
    try std.testing.expectEqual(@as(u8, 0), g.nodes[1].degrees[1]);
    try expectPair(x, F1_D1_PROVISIONAL, F1_D2_PROVISIONAL);
    // Oracle mode-1 preimage (122 B): spec v1 F1 hex with "/1"->"/2" and alg_id 01 after the mode byte.
    const pre_hex = "1b727572616c2e766563746f722d67726170682d6469676573742f3201010202000000010000001008040202000000010000000000010000000000000003000000010000000101006101000000000000000002020001000100620100000000000000010202000000000100630100000000000000000200000100";
    var pre: [122]u8 = undefined;
    _ = try std.fmt.hexToBytes(&pre, pre_hex);
    var want: vd.Digest = undefined;
    want[0] = 1;
    std.crypto.hash.sha2.Sha256.hash(&pre, want[1..], .{});
    const topology = try vd.ofGraph(.topology, g, "");
    const content = try vd.ofGraph(.content, g, "");
    try std.testing.expectEqualSlices(u8, &want, &topology);
    try std.testing.expect(!std.mem.eql(u8, &topology, &content));
}

test "VD-F2 input order does not matter (canonical sort) (PROVISIONAL)" {
    const rows = [_]v.Candidate{ f1[2], f1[0], f1[1] };
    const x = try build(base, .squared_l2, 1, &rows);
    defer destroy(x);
    try expectPair(x, F1_D1_PROVISIONAL, F1_D2_PROVISIONAL);
}

test "VD-F3 seed 2 (PROVISIONAL)" {
    const x = try build(base, .squared_l2, 2, &f1);
    defer destroy(x);
    try std.testing.expectEqual(@as(u8, 0), x.graph.header.max_level);
    try expectPair(x, F3_D1_PROVISIONAL, F3_D2_PROVISIONAL);
}

test "VD-F4 -0.0 keeps D1, changes D2 (PROVISIONAL)" {
    const rows = [_]v.Candidate{ .{ .id = "a", .revision = 1, .coordinates = &.{ neg_zero, 0 } }, f1[1], f1[2] };
    const x = try build(base, .squared_l2, 1, &rows);
    defer destroy(x);
    try expectPair(x, F1_D1_PROVISIONAL, F4_D2_PROVISIONAL);
}

test "VD-F5 revision is in the digest (PROVISIONAL)" {
    const rows = [_]v.Candidate{ .{ .id = "a", .revision = 2, .coordinates = &.{ 0, 0 } }, f1[1], f1[2] };
    const x = try build(base, .squared_l2, 1, &rows);
    defer destroy(x);
    try expectPair(x, F5_D1_PROVISIONAL, F5_D2_PROVISIONAL);
}

test "VD-F6 dot ties (PROVISIONAL)" {
    const rows = [_]v.Candidate{ .{ .id = "a", .revision = 1, .coordinates = &.{ 1, 0 } }, .{ .id = "b", .revision = 1, .coordinates = &.{ 0, 1 } }, .{ .id = "c", .revision = 1, .coordinates = &.{ -1, 0 } }, .{ .id = "d", .revision = 1, .coordinates = &.{ 0, -1 } } };
    const x = try build(base, .dot, 1, &rows);
    defer destroy(x);
    const g = &x.graph;
    try std.testing.expectEqual(@as(u16, 1), g.header.entry);
    const l0 = [_][3]u16{ .{ 1, 3, 2 }, .{ 0, 2, 3 }, .{ 1, 3, 0 }, .{ 0, 2, 1 } };
    for (l0, g.nodes) |want, node| try std.testing.expectEqualSlices(u16, &want, node.edges[0..node.degrees[0]]);
    try std.testing.expectEqualSlices(u16, &.{3}, g.nodes[1].edges[16..][0..g.nodes[1].degrees[1]]);
    try std.testing.expectEqualSlices(u16, &.{1}, g.nodes[3].edges[16..][0..g.nodes[3].degrees[1]]);
    try expectPair(x, F6_D1_PROVISIONAL, F6_D2_PROVISIONAL);
}

fn grid(comptime n: usize, ids: *[n][3]u8, coords: *[n][2]f32, rows: *[n]v.Candidate, comptime columns: usize, comptime step: f32) void {
    for (0..n) |i| {
        ids[i] = .{ 'n', '0' + @as(u8, @intCast(i / 10)), '0' + @as(u8, @intCast(i % 10)) };
        coords[i] = .{ @floatFromInt(i % columns), step * @as(f32, @floatFromInt(i / columns)) };
        rows[i] = .{ .id = &ids[i], .revision = 1, .coordinates = &coords[i] };
    }
}

test "VD-F7 n=17 layer 0 complete (PROVISIONAL)" {
    var ids: [17][3]u8 = undefined;
    var coords: [17][2]f32 = undefined;
    var rows: [17]v.Candidate = undefined;
    grid(17, &ids, &coords, &rows, 5, 1);
    const x = try build(base, .squared_l2, 1, &rows);
    defer destroy(x);
    try std.testing.expectEqual(@as(u16, 6), x.graph.header.entry);
    try expectPair(x, F7_D1_PROVISIONAL, F7_D2_PROVISIONAL);
}

test "VD-F8 n=40 pruning active, seed 7 (PROVISIONAL)" {
    var ids: [40][3]u8 = undefined;
    var coords: [40][2]f32 = undefined;
    var rows: [40]v.Candidate = undefined;
    grid(40, &ids, &coords, &rows, 6, 0.5);
    const x = try build(base, .squared_l2, 7, &rows);
    defer destroy(x);
    var upper: [6]usize = undefined;
    var count: usize = 0;
    for (x.graph.nodes, 0..) |node, i| {
        if (node.level > 0) {
            upper[count] = i;
            count += 1;
        }
    }
    try std.testing.expectEqualSlices(usize, &.{ 4, 15, 16, 23, 25, 38 }, upper[0..count]);
    try expectPair(x, F8_D1_PROVISIONAL, F8_D2_PROVISIONAL);
}

test "VD-B1 binding independence: same digests, different codec trailers (PROVISIONAL)" {
    var other = base;
    other.store_id = .{9} ** 16;
    other.incarnation = .{8} ** 16;
    other.root_digest = .{7} ** 32;
    other.branch_id = 2;
    other.snapshot = 11;
    other.generation = 3;
    const x = try build(base, .squared_l2, 1, &f1);
    defer destroy(x);
    const y = try build(other, .squared_l2, 1, &f1);
    defer destroy(y);
    try expectPair(x, F1_D1_PROVISIONAL, F1_D2_PROVISIONAL);
    try expectPair(y, F1_D1_PROVISIONAL, F1_D2_PROVISIONAL);
    const a = std.testing.allocator;
    const bx = try a.alloc(u8, x.graph.encoder_capacity);
    defer a.free(bx);
    const by = try a.alloc(u8, y.graph.encoder_capacity);
    defer a.free(by);
    const ex = try x.graph.encode(bx);
    const ey = try y.graph.encode(by);
    try std.testing.expect(!std.mem.eql(u8, ex[ex.len - 32 ..], ey[ey.len - 32 ..]));
    // R1: equal digests grant nothing; a read under the other binding is still InvalidBinding.
    var scratch: [2]f32 = undefined;
    try std.testing.expectError(error.InvalidBinding, y.graph.borrow.getInto(x.source.binding, 0, &scratch, y.source.read_ceiling));
}

test "model field is in the preimage (reserved empty until V-P7) (PROVISIONAL)" {
    const x = try build(base, .squared_l2, 1, &f1);
    defer destroy(x);
    try expectHex(MODEL_D2_MODEL_X_PROVISIONAL, try vd.ofGraph(.content, &x.graph, "x"));
}

test "compute refuses malformed parts (PROVISIONAL)" {
    const x = try build(base, .squared_l2, 1, &f1);
    defer destroy(x);
    const g = &x.graph;
    const ok: vd.Params = .{ .metric = 2, .dimension = 2, .coord_codec_version = g.header.binding.codec_version, .seed = 1, .entry = 1, .max_level = 1 };
    try expectHex(F1_D2_PROVISIONAL, try vd.compute(.content, ok, g.nodes, x.source.coordinates));
    try std.testing.expectError(error.InvalidInput, vd.compute(.content, ok, g.nodes, x.source.coordinates[0..5]));
    var bad = ok;
    bad.seed = 0;
    try std.testing.expectError(error.InvalidInput, vd.compute(.topology, bad, g.nodes, &.{}));
    bad = ok;
    bad.entry = 3;
    try std.testing.expectError(error.InvalidInput, vd.compute(.topology, bad, g.nodes, &.{}));
    bad = ok;
    bad.metric = 3;
    try std.testing.expectError(error.InvalidInput, vd.compute(.topology, bad, g.nodes, &.{}));
    try std.testing.expectError(error.InvalidInput, vd.compute(.topology, ok, g.nodes[0..0], &.{}));
    // Mode 1 ignores coordinates entirely.
    try expectHex(F1_D1_PROVISIONAL, try vd.compute(.topology, ok, g.nodes, &.{}));
}

/// Bot05 VD-FIXTURES-r1 VD-A1 alg2_same_preimage_differs: a value under another alg_id.
const ALG2_PROVISIONAL = "02d7b68edbc6fd691d85b2b139b6d9f57d97ca6a676c806c96bac79860b1ed7d5d";

test "VD-A1 canonical text form: 66 lowercase hex, alg_id first, round-trips (PROVISIONAL)" {
    const x = try build(base, .squared_l2, 1, &f1);
    defer destroy(x);
    const d1 = try vd.ofGraph(.topology, &x.graph, "");
    try std.testing.expectEqual(@as(usize, 33), d1.len);
    try std.testing.expectEqual(@as(usize, 66), vd.text_len);
    const text = vd.toText(d1);
    try std.testing.expectEqualStrings(F1_D1_PROVISIONAL, &text);
    try std.testing.expectEqualStrings("01", text[0..2]);
    try std.testing.expect(vd.eql(d1, try vd.parseText(&text)));
    try std.testing.expect(!vd.eql(d1, try vd.ofGraph(.content, &x.graph, "")));
}

test "VD-A1 malformed text and other alg_ids are refused; equality includes alg_id (PROVISIONAL)" {
    // 64-char raw SHA-256 (the value without its alg_id byte) is malformed.
    try std.testing.expectError(error.InvalidInput, vd.parseText(F1_D1_PROVISIONAL[2..]));
    // Uppercase is not canonical.
    var upper: vd.Text = undefined;
    @memcpy(&upper, F1_D1_PROVISIONAL);
    for (&upper) |*ch| ch.* = std.ascii.toUpper(ch.*);
    try std.testing.expectError(error.InvalidInput, vd.parseText(&upper));
    // Another alg_id is refused by parseText (only alg_id 1 is assigned).
    try std.testing.expectError(error.InvalidInput, vd.parseText(ALG2_PROVISIONAL));
    var prefixed: vd.Text = undefined;
    @memcpy(&prefixed, F1_D1_PROVISIONAL);
    prefixed[1] = '2';
    try std.testing.expectError(error.InvalidInput, vd.parseText(&prefixed));
    // Wrong lengths and non-hex.
    try std.testing.expectError(error.InvalidInput, vd.parseText(F1_D1_PROVISIONAL ++ "0"));
    try std.testing.expectError(error.InvalidInput, vd.parseText(F1_D1_PROVISIONAL[0..65]));
    var nonhex: vd.Text = undefined;
    @memcpy(&nonhex, F1_D1_PROVISIONAL);
    nonhex[10] = 'g';
    try std.testing.expectError(error.InvalidInput, vd.parseText(&nonhex));
    // Same trailing 32 bytes under a different alg_id byte never compare equal.
    const d1 = try vd.parseText(F1_D1_PROVISIONAL);
    var other = d1;
    other[0] = 2;
    try std.testing.expect(!vd.eql(d1, other));
    try std.testing.expect(vd.eql(d1, d1));
}

test "compute refuses nodes that are not in strictly ascending id order (PROVISIONAL)" {
    const x = try build(base, .squared_l2, 1, &f1);
    defer destroy(x);
    const g = &x.graph;
    const params: vd.Params = .{ .metric = 2, .dimension = 2, .coord_codec_version = g.header.binding.codec_version, .seed = 1, .entry = 1, .max_level = 1 };
    try expectHex(F1_D1_PROVISIONAL, try vd.compute(.topology, params, g.nodes, &.{}));
    const swapped = [_]@TypeOf(g.nodes[0]){ g.nodes[1], g.nodes[0], g.nodes[2] };
    try std.testing.expectError(error.InvalidInput, vd.compute(.topology, params, &swapped, &.{}));
    const duplicate = [_]@TypeOf(g.nodes[0]){ g.nodes[0], g.nodes[0], g.nodes[2] };
    try std.testing.expectError(error.InvalidInput, vd.compute(.topology, params, &duplicate, &.{}));
}
