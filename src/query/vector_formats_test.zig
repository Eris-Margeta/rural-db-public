//! Tests for V-FORMAT-REGISTRY (src/query/vector_formats.zig). Every entry is cross-checked
//! against its unit's source twice: the module's pub constant (imported) and the declaration
//! text, read with ONE LITERAL @embedFile PER ENTRY (table `embedded` below), so a drift in either
//! fails here and scripts/verify.py can hash every embedded input (r2: Bot03 REVISE, build 3).
//! The Merkle entries are checked against V-MERKLE-LEAF r1's vector_merkle.zig (r2: Bot07 r1
//! defect 1), with no status pin. Expected tables are mirrored by
//! reviews/Bot06/next-20261010T1640/V-FORMAT-REGISTRY/r2/work/vf_model_r2.py (independent Python).
//! NOT compiled or run by its author (patch only; `zig ast-check` clean).
const std = @import("std");
const vf = @import("vector_formats.zig");
const literal = @import("vector_literal.zig");
const vd = @import("hnsw_graph_digest.zig");
const vs = @import("vector_space.zig");
const vdef = @import("vector_definition.zig");
const vq = @import("vector_quant_int8.zig");
const vea = @import("vector_exact_acc.zig");
const vm = @import("vector_merkle.zig");

/// One row per registry entry: the entry's defining file and its text, embedded with a literal
/// path (verify.py resolved_closure accepts only @embedFile("<string literal>")).
const Embedded = struct { key: []const u8, file: []const u8, text: []const u8 };
const embedded = [_]Embedded{
    .{ .key = "vector-literal", .file = "vector_literal.zig", .text = @embedFile("vector_literal.zig") },
    .{ .key = "vector-graph-digest", .file = "hnsw_graph_digest.zig", .text = @embedFile("hnsw_graph_digest.zig") },
    .{ .key = "vector-space", .file = "vector_space.zig", .text = @embedFile("vector_space.zig") },
    .{ .key = "vector-definition", .file = "vector_definition.zig", .text = @embedFile("vector_definition.zig") },
    .{ .key = "quant_rule", .file = "vector_quant_int8.zig", .text = @embedFile("vector_quant_int8.zig") },
    .{ .key = "score_rule", .file = "vector_exact_acc.zig", .text = @embedFile("vector_exact_acc.zig") },
    .{ .key = "vector-merkle-leaf", .file = "vector_merkle.zig", .text = @embedFile("vector_merkle.zig") },
    .{ .key = "vector-merkle-node", .file = "vector_merkle.zig", .text = @embedFile("vector_merkle.zig") },
};

fn embeddedFor(key: []const u8) ?Embedded {
    for (embedded) |e| if (std.mem.eql(u8, e.key, key)) return e;
    return null;
}

const expected_keys = [_][]const u8{
    "vector-literal", "vector-graph-digest", "vector-space",       "vector-definition",
    "quant_rule",     "score_rule",          "vector-merkle-leaf", "vector-merkle-node",
};

/// Canopy rows (area .canopy, VEC-1 section 5): defined outside src/query, so they have no literal
/// @embedFile entry here; src/modalities/canopy/vector/definition2_test.zig cross-checks them through
/// @import("rural"); the CV-07 rows (dead, tail) also from store_test.zig; the CV-10 rows (rotation, stream)
/// also from rotation_test.zig and prng_test.zig; the CV-11 row (graph) also from graph_build_test.zig;
/// the CV-13 row (bits) also from bits_test.zig.
const canopy_keys = [_][]const u8{
    "vector-definition/2",    "canopy.vector-truth", "canopy.vector-manifest", "canopy.vector-derived",
    "canopy.vector-rotation", "canopy.vector-q8",    "canopy.vector-bits",     "canopy.vector-graph",
    "quant_rule/2",           "canopy.vector-dead",  "canopy.vector-tail",     "canopy.stream",
};

fn queryRows() usize {
    var n: usize = 0;
    for (vf.formats) |f| {
        if (f.area == .query) n += 1;
    }
    return n;
}

test "registry: every constant is present and unique (D10.2)" {
    try std.testing.expectEqual(expected_keys.len + canopy_keys.len, vf.formats.len);
    try std.testing.expectEqual(expected_keys.len, queryRows());
    for (canopy_keys) |k| {
        const f = vf.find(k) orelse return error.MissingFormat;
        try std.testing.expect(f.area == .canopy);
        if (f.domain) |d| try std.testing.expect(vf.byDomain(d).?.area == .canopy);
    }
    for (expected_keys) |k| {
        try std.testing.expect((vf.find(k) orelse return error.MissingFormat).area == .query);
        const f = vf.find(k) orelse return error.MissingFormat;
        try std.testing.expectEqualStrings(k, f.key);
        if (f.domain) |d| {
            try std.testing.expectEqual(f.version, vf.domainVersion(d).?);
            try std.testing.expectEqualStrings(k, vf.byDomain(d).?.key);
        }
    }
    for (vf.formats, 0..) |a, i| {
        for (vf.formats[i + 1 ..]) |b| {
            try std.testing.expect(!std.mem.eql(u8, a.key, b.key));
            if (a.domain != null and b.domain != null) try std.testing.expect(!std.mem.eql(u8, a.domain.?, b.domain.?));
        }
        try std.testing.expectEqual(a.kind == .digest, a.alg_id != null);
    }
    try std.testing.expect(vf.find("vector-segment") == null); // not leased into the registry yet
    try std.testing.expect(vf.byDomain("rural.vector-space/2") == null);
    try std.testing.expect(vf.domainVersion("rural.vector-space/01") == null);
    try std.testing.expect(vf.domainVersion("rural.vector-space/") == null);
    try std.testing.expect(vf.domainVersion("rural.vector-space") == null);
}

test "registry: accepted entries equal the unit sources (pub constants)" {
    try std.testing.expectEqualStrings(vf.find("vector-literal").?.domain.?, literal.encoding);
    try std.testing.expectEqualStrings(vf.find("vector-graph-digest").?.domain.?, vd.domain);
    try std.testing.expectEqual(vf.find("vector-graph-digest").?.alg_id.?, vd.alg_sha256);
    try std.testing.expectEqualStrings(vf.find("vector-space").?.domain.?, vs.domain);
    try std.testing.expectEqual(vf.find("vector-space").?.alg_id.?, vs.alg_sha256);
    try std.testing.expectEqualStrings(vf.find("vector-definition").?.domain.?, vdef.domain);
    try std.testing.expectEqual(vf.find("vector-definition").?.alg_id.?, vdef.alg_sha256);
    try std.testing.expectEqual(vf.find("quant_rule").?.version, @as(u32, vq.quant_rule));
    try std.testing.expectEqual(vf.find("score_rule").?.version, @as(u32, vea.score_rule));
    try std.testing.expectEqualStrings(vf.find("vector-merkle-leaf").?.domain.?, vm.leaf_domain);
    try std.testing.expectEqual(vf.find("vector-merkle-leaf").?.alg_id.?, vm.alg_sha256);
    try std.testing.expectEqualStrings(vf.find("vector-merkle-node").?.domain.?, vm.node_domain);
    try std.testing.expectEqual(vf.find("vector-merkle-node").?.alg_id.?, vm.alg_sha256);
    try std.testing.expectEqual(vf.alg_sha256, vd.alg_sha256);
}

test "registry: every entry has exactly one literal @embedFile source naming its file" {
    try std.testing.expectEqual(queryRows(), embedded.len);
    for (vf.formats) |f| {
        if (f.area != .query) continue;
        var n: usize = 0;
        for (embedded) |e| {
            if (!std.mem.eql(u8, e.key, f.key)) continue;
            n += 1;
            try std.testing.expectEqualStrings(f.file, e.file);
            try std.testing.expect(e.text.len > 0);
        }
        try std.testing.expectEqual(@as(usize, 1), n);
    }
}

fn expectDecl(key: []const u8, comptime fmt: []const u8, args: anytype) !void {
    const e = embeddedFor(key) orelse return error.MissingEmbeddedSource;
    var buf: [160]u8 = undefined;
    const needle = try std.fmt.bufPrint(&buf, fmt, args);
    if (std.mem.indexOf(u8, e.text, needle) == null) {
        std.debug.print("missing in {s}: {s}\n", .{ e.file, needle });
        return error.DeclarationNotFound;
    }
}

test "registry: accepted entries equal the declaration text (@embedFile)" {
    try expectDecl("vector-literal", "pub const encoding = \"{s}\";", .{vf.find("vector-literal").?.domain.?});
    try expectDecl("vector-graph-digest", "pub const domain = \"{s}\";", .{vf.find("vector-graph-digest").?.domain.?});
    try expectDecl("vector-graph-digest", "pub const alg_sha256: u8 = {d};", .{vf.find("vector-graph-digest").?.alg_id.?});
    try expectDecl("vector-space", "pub const domain = \"{s}\";", .{vf.find("vector-space").?.domain.?});
    try expectDecl("vector-space", "pub const alg_sha256: u8 = {d};", .{vf.find("vector-space").?.alg_id.?});
    try expectDecl("vector-definition", "pub const domain = \"{s}\";", .{vf.find("vector-definition").?.domain.?});
    try expectDecl("vector-definition", "pub const alg_sha256: u8 = vs.alg_sha256;", .{});
    try expectDecl("quant_rule", "pub const quant_rule: u8 = {d};", .{vf.find("quant_rule").?.version});
    try expectDecl("score_rule", "pub const score_rule: u32 = {d};", .{vf.find("score_rule").?.version});
    try expectDecl("vector-merkle-leaf", "pub const leaf_domain = \"{s}\";", .{vf.find("vector-merkle-leaf").?.domain.?});
    try expectDecl("vector-merkle-leaf", "pub const alg_sha256: u8 = vs.alg_sha256;", .{});
    try expectDecl("vector-merkle-node", "pub const node_domain = \"{s}\";", .{vf.find("vector-merkle-node").?.domain.?});
    try expectDecl("vector-merkle-node", "pub const alg_sha256: u8 = vs.alg_sha256;", .{});
}

test "registry: Merkle leaf and node domains equal V-MERKLE-LEAF r1 and are distinct" {
    const leaf = vf.find("vector-merkle-leaf").?;
    const node = vf.find("vector-merkle-node").?;
    try std.testing.expectEqualStrings("rural.vector-merkle-leaf/1", leaf.domain.?);
    try std.testing.expectEqualStrings("rural.vector-merkle-node/1", node.domain.?);
    try std.testing.expectEqualStrings(vm.leaf_domain, leaf.domain.?);
    try std.testing.expectEqualStrings(vm.node_domain, node.domain.?);
    try std.testing.expectEqual(vm.alg_sha256, leaf.alg_id.?);
    try std.testing.expectEqual(vm.alg_sha256, node.alg_id.?);
    try std.testing.expect(!std.mem.eql(u8, leaf.domain.?, node.domain.?));
    const z = [_]u8{0} ** 32;
    try std.testing.expectError(error.DomainMismatch, vf.eql(
        .{ .domain = leaf.domain.?, .alg_id = 1, .bytes = &z },
        .{ .domain = node.domain.?, .alg_id = 1, .bytes = &z },
    ));
}

test "eql: defined only for equal (domain, alg_id); a mismatched alg_id is refused (D10.3)" {
    const a = [_]u8{0xab} ** 32;
    const b = [_]u8{0xab} ** 31 ++ [_]u8{0xac};
    const sp = "rural.vector-space/1";
    try std.testing.expect(try vf.eql(.{ .domain = sp, .alg_id = 1, .bytes = &a }, .{ .domain = sp, .alg_id = 1, .bytes = &a }));
    try std.testing.expect(!(try vf.eql(.{ .domain = sp, .alg_id = 1, .bytes = &a }, .{ .domain = sp, .alg_id = 1, .bytes = &b })));
    try std.testing.expectError(error.AlgMismatch, vf.eql(.{ .domain = sp, .alg_id = 1, .bytes = &a }, .{ .domain = sp, .alg_id = 2, .bytes = &a }));
    try std.testing.expectError(error.AlgMismatch, vf.eql(.{ .domain = sp, .alg_id = 0, .bytes = &a }, .{ .domain = sp, .alg_id = 1, .bytes = &a }));
    try std.testing.expectError(error.UnknownAlg, vf.eql(.{ .domain = sp, .alg_id = 2, .bytes = &a }, .{ .domain = sp, .alg_id = 2, .bytes = &a }));
    try std.testing.expectError(error.DomainMismatch, vf.eql(.{ .domain = sp, .alg_id = 1, .bytes = &a }, .{ .domain = "rural.vector-definition/1", .alg_id = 1, .bytes = &a }));
    try std.testing.expectError(error.UnknownDomain, vf.eql(.{ .domain = "rural.vector-space/2", .alg_id = 1, .bytes = &a }, .{ .domain = sp, .alg_id = 1, .bytes = &a }));
    try std.testing.expectError(error.UnknownDomain, vf.eql(.{ .domain = "rural.vector-literal/1", .alg_id = 1, .bytes = &a }, .{ .domain = "rural.vector-literal/1", .alg_id = 1, .bytes = &a }));
    try std.testing.expectError(error.InvalidLength, vf.eql(.{ .domain = sp, .alg_id = 1, .bytes = a[0..31] }, .{ .domain = sp, .alg_id = 1, .bytes = &a }));
}

test "fromPublished: alg_id || bytes is split and checked (D10.1)" {
    const v = [_]u8{1} ++ [_]u8{0x5a} ** 32;
    const t = try vf.fromPublished("rural.vector-graph-digest/2", &v);
    try std.testing.expectEqual(@as(u8, 1), t.alg_id);
    try std.testing.expectEqual(@as(usize, 32), t.bytes.len);
    const w = [_]u8{2} ++ [_]u8{0x5a} ** 32;
    try std.testing.expectError(error.UnknownAlg, vf.fromPublished("rural.vector-graph-digest/2", &w));
    try std.testing.expectError(error.InvalidLength, vf.fromPublished("rural.vector-graph-digest/2", v[0..32]));
    try std.testing.expectError(error.InvalidLength, vf.fromPublished("rural.vector-graph-digest/2", &[_]u8{}));
    try std.testing.expectError(error.UnknownDomain, vf.fromPublished("rural.vector-graph-digest/1", &v));
}
