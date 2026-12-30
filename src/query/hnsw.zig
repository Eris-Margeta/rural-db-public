//! Bounded owned in-memory graph/codec. Caller supplies the authorized slice.
//! Codec stores IDs/revisions/adjacency, not coordinates. Decode requires the
//! caller-owned immutable candidate set from the exact binding/root. Same-binding
//! substituted coordinates cannot be authenticated by this in-memory codec.
//! This unit provides neither query delivery nor persisted graph authority.
const std = @import("std");
const vector = @import("vector_search.zig");
const numeric = @import("../model/canonical_value.zig");
pub const profile_id: u8 = 1;
pub const nodes_max: usize = 64;
pub const dimension_max: usize = 256;
pub const result_max: usize = 16;
pub const m: usize = 8;
pub const degree_max_layer0: usize = 16;
pub const degree_max_upper: usize = 8;
pub const layers_max: usize = 4;
pub const ef_construction: usize = 32;
pub const ef_search_balanced: usize = 16;
pub const ef_search_quality: usize = 32;
pub const distance_evaluations_max_query: usize = 64;
pub const edge_inspections_max_query: usize = 4096;
pub const construction_distance_evaluations_max: usize = 16384;
pub const construction_edge_inspections_max: usize = 262144;
pub const memory_cap_default: usize = 1 << 20;
pub const header_bytes: usize = 176;
pub const min_encoded_bytes: usize = 220;
pub const max_encoded_bytes: usize = 13904;
pub const Error = vector.Error || error{ InvalidGraph, InputLimit, BufferTooSmall, OutOfMemory };
pub const Limits = struct {
    memory_bytes: usize = memory_cap_default,
    construction_distance_evaluations_max: usize = 16384,
    construction_edge_inspections_max: usize = 262144,
};
pub const Work = struct { distance_evaluations: u64 = 0, edge_inspections: u64 = 0, counted_bytes: usize = 0, level_hashes: u32 = 0 };
pub const Node = struct { id: []const u8, revision: u64, level: u8, coordinates: []const f32, degree: [4]u8, layer0: [16]u8, upper: [3][8]u8 };
pub const Graph = struct {
    allocator: std.mem.Allocator,
    binding: vector.Binding,
    filter_digest: [32]u8,
    seed: u64,
    entry: u8,
    max_level: u8,
    nodes: []Node,
    ids_buffer: []u8,
    coordinates_buffer: []f32,
    pub fn deinit(self: *Graph) void {
        self.allocator.free(self.coordinates_buffer);
        self.allocator.free(self.ids_buffer);
        self.allocator.free(self.nodes);
        self.* = undefined;
    }
};
fn validateBinding(requested: vector.Binding, current: vector.Binding) vector.Error!void {
    if (std.mem.allEqual(u8, &requested.store_id, 0) or std.mem.allEqual(u8, &requested.incarnation, 0) or std.mem.allEqual(u8, &requested.root_digest, 0) or requested.branch_id == 0 or requested.policy_epoch == 0 or requested.space == 0 or requested.generation == 0) return error.InvalidBinding;
    if (!std.mem.eql(u8, &requested.store_id, &current.store_id)) return error.StoreMismatch;
    if (!std.mem.eql(u8, &requested.incarnation, &current.incarnation)) return error.IncarnationMismatch;
    if (!std.mem.eql(u8, &requested.root_digest, &current.root_digest)) return error.RootMismatch;
    if (requested.branch_id != current.branch_id) return error.BranchMismatch;
    if (requested.snapshot != current.snapshot) return error.SnapshotMismatch;
    if (requested.policy_epoch != current.policy_epoch) return error.PolicyMismatch;
    if (requested.space != current.space) return error.SpaceMismatch;
    if (requested.generation != current.generation) return error.GenerationMismatch;
    if (requested.metric != current.metric) return error.MetricMismatch;
    if (requested.codec_version != current.codec_version) return error.CodecMismatch;
    if (requested.codec_version != numeric.exact_f32_codec_version) return error.UnsupportedCodec;
    if (requested.dimension != current.dimension or requested.dimension == 0 or requested.dimension > 256) return error.DimensionMismatch;
}
fn before(metric: vector.Metric, a: vector.Hit, b: vector.Hit) bool {
    if (a.score == b.score) return std.mem.lessThan(u8, a.id, b.id);
    return if (metric == .squared_l2) a.score < b.score else a.score > b.score;
}
fn checkLimits(l: Limits) Error!void {
    if (l.memory_bytes > memory_cap_default or l.construction_distance_evaluations_max > construction_distance_evaluations_max or l.construction_edge_inspections_max > construction_edge_inspections_max) return error.BudgetExceeded;
}
fn checkCandidates(binding: vector.Binding, candidates: []const vector.Candidate) Error!usize {
    var bytes: usize = 0;
    for (candidates, 0..) |c, i| {
        if (c.id.len == 0 or c.id.len > 160 or c.revision == 0 or !std.unicode.utf8ValidateSlice(c.id)) return error.InvalidCandidate;
        for (candidates[0..i]) |p| if (std.mem.eql(u8, c.id, p.id)) return error.InvalidCandidate;
        if (c.coordinates.len != binding.dimension) return error.DimensionMismatch;
        var nonzero = false;
        for (c.coordinates) |x| {
            if (!std.math.isFinite(x)) return error.NonFinite;
            nonzero = nonzero or x != 0;
        }
        if (binding.metric == .cosine and !nonzero) return error.ZeroNorm;
        bytes += c.id.len;
    }
    return bytes;
}
pub fn levelFor(seed: u64, id: []const u8) u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("RURAL-HNSW-LEVEL-V1");
    var seed_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &seed_bytes, seed, .little);
    h.update(&seed_bytes);
    const length = [_]u8{@intCast(id.len)};
    h.update(&length);
    h.update(id);
    var digest: [32]u8 = undefined;
    h.final(&digest);
    return @intCast(@min(3, @ctz(std.mem.readInt(u64, digest[0..8], .little)) / 3));
}
fn neighbors(n: *Node, layer: usize) []u8 {
    return if (layer == 0) &n.layer0 else &n.upper[layer - 1];
}
fn constNeighbors(n: *const Node, layer: usize) []const u8 {
    return if (layer == 0) &n.layer0 else &n.upper[layer - 1];
}
fn cap(layer: usize) usize {
    return if (layer == 0) 16 else 8;
}
fn copyGraph(allocator: std.mem.Allocator, binding: vector.Binding, filter: [32]u8, seed: u64, source: []const Node, id_bytes: usize) Error!Graph {
    const nodes = try allocator.alloc(Node, source.len);
    errdefer allocator.free(nodes);
    const ids = try allocator.alloc(u8, id_bytes);
    errdefer allocator.free(ids);
    const coords = try allocator.alloc(f32, source.len * binding.dimension);
    errdefer allocator.free(coords);
    var offset: usize = 0;
    for (source, 0..) |s, i| {
        nodes[i] = s;
        @memcpy(ids[offset..][0..s.id.len], s.id);
        nodes[i].id = ids[offset..][0..s.id.len];
        offset += s.id.len;
        @memcpy(coords[i * binding.dimension ..][0..binding.dimension], s.coordinates);
        nodes[i].coordinates = coords[i * binding.dimension ..][0..binding.dimension];
    }
    return .{ .allocator = allocator, .binding = binding, .filter_digest = filter, .seed = seed, .entry = 0, .max_level = 0, .nodes = nodes, .ids_buffer = ids, .coordinates_buffer = coords };
}
const Construction = struct {
    graph: *Graph,
    limits: Limits,
    work: *Work,
    scores: []f64,
    valid: []u8,
    fn distance(c: *Construction, a: u8, b: u8) Error!f64 {
        std.debug.assert(a != b);
        const lo: usize = @min(a, b);
        const hi: usize = @max(a, b);
        const index = hi * (hi - 1) / 2 + lo;
        const mask = @as(u8, 1) << @as(u3, @intCast(index % 8));
        if (c.valid[index / 8] & mask != 0) return c.scores[index];
        if (c.work.distance_evaluations >= c.limits.construction_distance_evaluations_max) return error.BudgetExceeded;
        c.work.distance_evaluations += 1;
        c.scores[index] = try vector.score(c.graph.binding.metric, c.graph.nodes[lo].coordinates, c.graph.nodes[hi].coordinates);
        c.valid[index / 8] |= mask;
        return c.scores[index];
    }
    fn closer(c: *Construction, q: u8, a: u8, b: u8) Error!bool {
        const na = c.graph.nodes[a];
        const nb = c.graph.nodes[b];
        return before(c.graph.binding.metric, .{ .id = na.id, .revision = na.revision, .score = try c.distance(q, a) }, .{ .id = nb.id, .revision = nb.revision, .score = try c.distance(q, b) });
    }
    fn edges(c: *Construction, count: usize) Error!void {
        if (count > c.limits.construction_edge_inspections_max - @as(usize, @intCast(c.work.edge_inspections))) return error.BudgetExceeded;
        c.work.edge_inspections += count;
    }
    fn insertSorted(c: *Construction, q: u8, list: *[64]u8, len: *usize, value: u8) Error!void {
        var at: usize = 0;
        while (at < len.* and !(try c.closer(q, value, list[at]))) : (at += 1) {}
        var j = len.*;
        while (j > at) : (j -= 1) list[j] = list[j - 1];
        list[at] = value;
        len.* += 1;
    }
    fn searchLayer(c: *Construction, q: u8, entry: []const u8, ef: usize, layer: usize, result: *[64]u8) Error!usize {
        var queue: [64]u8 = undefined;
        var qlen: usize = 0;
        var rlen: usize = 0;
        var visited: u64 = 0;
        for (entry) |e| {
            visited |= @as(u64, 1) << @as(u6, @intCast(e));
            _ = try c.distance(q, e);
            try c.insertSorted(q, &queue, &qlen, e);
            try c.insertSorted(q, result, &rlen, e);
        }
        while (qlen != 0) {
            const best = queue[0];
            qlen -= 1;
            std.mem.copyForwards(u8, queue[0..qlen], queue[1..][0..qlen]);
            if (try c.closer(q, result[rlen - 1], best)) break;
            const n = &c.graph.nodes[best];
            for (constNeighbors(n, layer)[0..n.degree[layer]]) |e| {
                try c.edges(1);
                const mask = @as(u64, 1) << @as(u6, @intCast(e));
                if (visited & mask != 0) continue;
                visited |= mask;
                _ = try c.distance(q, e);
                if (rlen < ef or try c.closer(q, e, result[rlen - 1])) {
                    try c.insertSorted(q, &queue, &qlen, e);
                    try c.insertSorted(q, result, &rlen, e);
                    if (rlen > ef) rlen = ef;
                }
            }
        }
        return rlen;
    }
    fn install(c: *Construction, target: u8, layer: usize, selected: []const u8) void {
        const n = &c.graph.nodes[target];
        n.degree[layer] = @intCast(selected.len);
        const dest = neighbors(n, layer);
        @memcpy(dest[0..selected.len], selected);
        std.mem.sort(u8, dest[0..selected.len], {}, comptime std.sort.asc(u8));
    }
    fn link(c: *Construction, target: u8, incoming: u8, layer: usize) Error!void {
        const n = &c.graph.nodes[target];
        var candidates: [64]u8 = undefined;
        const old = constNeighbors(n, layer)[0..n.degree[layer]];
        @memcpy(candidates[0..old.len], old);
        candidates[old.len] = incoming;
        var count = old.len + 1;
        if (count > cap(layer)) {
            try c.edges(count);
            var sorted: [64]u8 = undefined;
            var len: usize = 0;
            for (candidates[0..count]) |e| try c.insertSorted(target, &sorted, &len, e);
            count = cap(layer);
            @memcpy(candidates[0..count], sorted[0..count]);
        }
        c.install(target, layer, candidates[0..count]);
    }
    fn add(c: *Construction, index: u8) Error!void {
        var entry: [64]u8 = undefined;
        entry[0] = c.graph.entry;
        var entry_len: usize = 1;
        const level = c.graph.nodes[index].level;
        var layer: usize = c.graph.max_level;
        while (layer > level) : (layer -= 1) {
            var r: [64]u8 = undefined;
            _ = try c.searchLayer(index, entry[0..entry_len], 1, layer, &r);
            entry[0] = r[0];
            entry_len = 1;
        }
        layer = @min(level, c.graph.max_level);
        while (true) {
            var r: [64]u8 = undefined;
            const count = try c.searchLayer(index, entry[0..entry_len], ef_construction, layer, &r);
            const selected = r[0..@min(m, count)];
            c.install(index, layer, selected);
            for (selected) |e| try c.link(e, index, layer);
            @memcpy(entry[0..count], r[0..count]);
            entry_len = count;
            if (layer == 0) break;
            layer -= 1;
        }
        if (level > c.graph.max_level) {
            c.graph.entry = index;
            c.graph.max_level = level;
        }
    }
};
pub fn build(allocator: std.mem.Allocator, requested: vector.Binding, current: vector.Binding, filter_digest: [32]u8, candidates: []const vector.Candidate, seed: u64, limits: Limits, work: *Work) Error!Graph {
    work.* = .{};
    try validateBinding(requested, current);
    if (std.mem.allEqual(u8, &filter_digest, 0)) return error.InvalidBinding;
    if (candidates.len == 0) return error.InvalidCandidate;
    if (candidates.len > nodes_max) return error.BudgetExceeded;
    try checkLimits(limits);
    const id_bytes = try checkCandidates(requested, candidates);
    if (seed == 0) return error.InvalidGraph;
    const pairs = candidates.len * (candidates.len - 1) / 2;
    work.counted_bytes = candidates.len * @sizeOf(Node) + id_bytes + candidates.len * requested.dimension * @sizeOf(f32) + pairs * @sizeOf(f64) + (pairs + 7) / 8;
    if (work.counted_bytes > limits.memory_bytes) return error.BudgetExceeded;
    var order: [64]usize = undefined;
    for (0..candidates.len) |i| order[i] = i;
    const less = struct {
        fn call(cs: []const vector.Candidate, a: usize, b: usize) bool {
            return std.mem.lessThan(u8, cs[a].id, cs[b].id);
        }
    }.call;
    std.mem.sort(usize, order[0..candidates.len], candidates, less);
    var source: [64]Node = undefined;
    for (order[0..candidates.len], 0..) |idx, i| source[i] = .{ .id = candidates[idx].id, .revision = candidates[idx].revision, .coordinates = candidates[idx].coordinates, .level = 0, .degree = .{0} ** 4, .layer0 = .{0} ** 16, .upper = .{.{0} ** 8} ** 3 };
    var graph = try copyGraph(allocator, requested, filter_digest, seed, source[0..candidates.len], id_bytes);
    errdefer graph.deinit();
    const scores = try allocator.alloc(f64, pairs);
    defer allocator.free(scores);
    const valid = try allocator.alloc(u8, (pairs + 7) / 8);
    defer allocator.free(valid);
    @memset(valid, 0);
    for (graph.nodes) |*n| {
        n.level = levelFor(seed, n.id);
        work.level_hashes += 1;
    }
    graph.max_level = graph.nodes[0].level;
    var construction: Construction = .{ .graph = &graph, .limits = limits, .work = work, .scores = scores, .valid = valid };
    for (1..graph.nodes.len) |i| try construction.add(@intCast(i));
    try validate(&graph);
    return graph;
}
pub fn validate(graph: *const Graph) Error!void {
    try validateBinding(graph.binding, graph.binding);
    if (graph.nodes.len == 0 or graph.nodes.len > 64 or graph.seed == 0 or std.mem.allEqual(u8, &graph.filter_digest, 0) or graph.entry >= graph.nodes.len or graph.max_level > 3) return error.InvalidGraph;
    var highest: u8 = 0;
    var entry: usize = 0;
    for (graph.nodes, 0..) |n, i| {
        if (n.level > 3 or n.id.len == 0 or n.id.len > 160 or n.revision == 0 or !std.unicode.utf8ValidateSlice(n.id)) return error.InvalidGraph;
        if (i > 0 and !std.mem.lessThan(u8, graph.nodes[i - 1].id, n.id)) return error.InvalidGraph;
        if (n.coordinates.len != graph.binding.dimension or n.level != levelFor(graph.seed, n.id)) return error.InvalidGraph;
        var nonzero = false;
        for (n.coordinates) |x| {
            if (!std.math.isFinite(x)) return error.InvalidGraph;
            nonzero = nonzero or x != 0;
        }
        if (graph.binding.metric == .cosine and !nonzero) return error.InvalidGraph;
        if (n.level > highest) {
            highest = n.level;
            entry = i;
        }
        for (0..4) |layer| {
            const degree = n.degree[layer];
            if (layer > n.level) {
                if (degree != 0) return error.InvalidGraph;
                continue;
            }
            if (degree > cap(layer)) return error.InvalidGraph;
            var available = false;
            for (graph.nodes, 0..) |other, j| {
                if (j != i and other.level >= layer) available = true;
            }
            if ((degree != 0) != available) return error.InvalidGraph;
            const edges = constNeighbors(&n, layer)[0..degree];
            for (edges, 0..) |e, k| if (e >= graph.nodes.len or e == i or graph.nodes[e].level < layer or (k > 0 and edges[k - 1] >= e)) return error.InvalidGraph;
        }
    }
    if (graph.max_level != highest or graph.entry != entry) return error.InvalidGraph;
}
pub fn encodedLen(graph: *const Graph) Error!usize {
    try validate(graph);
    var length: usize = header_bytes + 32;
    for (graph.nodes) |n| {
        length += 10 + n.id.len;
        for (0..@as(usize, n.level) + 1) |l| length += 1 + n.degree[l];
    }
    return length;
}
pub fn encode(graph: *const Graph, out: []u8) Error![]u8 {
    const length = try encodedLen(graph);
    if (out.len < length) return error.BufferTooSmall;
    const bytes = out[0..length];
    @memset(bytes, 0);
    @memcpy(bytes[0..8], "RURHNSW1");
    std.mem.writeInt(u32, bytes[8..12], 1, .little);
    bytes[12] = profile_id;
    bytes[13] = switch (graph.binding.metric) {
        .dot => 0,
        .cosine => 1,
        .squared_l2 => 2,
    };
    std.mem.writeInt(u16, bytes[14..16], @intCast(graph.binding.dimension), .little);
    @memcpy(bytes[16..32], &graph.binding.store_id);
    @memcpy(bytes[32..48], &graph.binding.incarnation);
    @memcpy(bytes[48..80], &graph.binding.root_digest);
    std.mem.writeInt(u64, bytes[80..88], graph.binding.branch_id, .little);
    std.mem.writeInt(u64, bytes[88..96], graph.binding.snapshot, .little);
    std.mem.writeInt(u64, bytes[96..104], graph.binding.policy_epoch, .little);
    std.mem.writeInt(u64, bytes[104..112], graph.binding.space, .little);
    std.mem.writeInt(u64, bytes[112..120], graph.binding.generation, .little);
    std.mem.writeInt(u32, bytes[120..124], graph.binding.codec_version, .little);
    std.mem.writeInt(u64, bytes[124..132], graph.seed, .little);
    bytes[132] = @intCast(graph.nodes.len);
    bytes[133] = graph.entry;
    bytes[134] = graph.max_level;
    @memcpy(bytes[135..139], &[_]u8{ 8, 16, 8, 4 });
    std.mem.writeInt(u16, bytes[140..142], 32, .little);
    @memcpy(bytes[144..176], &graph.filter_digest);
    var offset: usize = header_bytes;
    for (graph.nodes) |n| {
        bytes[offset] = n.level;
        bytes[offset + 1] = @intCast(n.id.len);
        offset += 2;
        @memcpy(bytes[offset..][0..n.id.len], n.id);
        offset += n.id.len;
        std.mem.writeInt(u64, bytes[offset..][0..8], n.revision, .little);
        offset += 8;
    }
    for (graph.nodes) |n| for (0..@as(usize, n.level) + 1) |l| {
        bytes[offset] = n.degree[l];
        offset += 1;
        const edges = constNeighbors(&n, l)[0..n.degree[l]];
        @memcpy(bytes[offset..][0..edges.len], edges);
        offset += edges.len;
    };
    std.crypto.hash.sha2.Sha256.hash(bytes[0..offset], bytes[offset..][0..32], .{});
    return bytes;
}
fn take(bytes: []const u8, offset: *usize, count: usize) Error![]const u8 {
    if (offset.* > bytes.len or count > bytes.len - offset.*) return error.InvalidGraph;
    const result = bytes[offset.*..][0..count];
    offset.* += count;
    return result;
}
pub fn decode(allocator: std.mem.Allocator, bytes: []const u8, current: vector.Binding, filter_digest: [32]u8, candidates: []const vector.Candidate, limits: Limits, work: *Work) Error!Graph {
    work.* = .{};
    if (bytes.len > max_encoded_bytes) return error.InputLimit;
    if (bytes.len < min_encoded_bytes) return error.InvalidGraph;
    const body = bytes[0 .. bytes.len - 32];
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(body, &digest, .{});
    if (!std.mem.eql(u8, &digest, bytes[bytes.len - 32 ..])) return error.InvalidGraph;
    if (!std.mem.eql(u8, bytes[0..8], "RURHNSW1") or std.mem.readInt(u32, bytes[8..12], .little) != 1 or bytes[12] != 1 or !std.mem.eql(u8, bytes[135..139], &[_]u8{ 8, 16, 8, 4 }) or bytes[139] != 0 or std.mem.readInt(u16, bytes[140..142], .little) != 32 or bytes[142] != 0 or bytes[143] != 0) return error.InvalidGraph;
    const metric: vector.Metric = switch (bytes[13]) {
        0 => .dot,
        1 => .cosine,
        2 => .squared_l2,
        else => return error.InvalidGraph,
    };
    var binding = current;
    @memcpy(&binding.store_id, bytes[16..32]);
    @memcpy(&binding.incarnation, bytes[32..48]);
    @memcpy(&binding.root_digest, bytes[48..80]);
    binding.metric = metric;
    binding.dimension = std.mem.readInt(u16, bytes[14..16], .little);
    binding.branch_id = std.mem.readInt(u64, bytes[80..88], .little);
    binding.snapshot = std.mem.readInt(u64, bytes[88..96], .little);
    binding.policy_epoch = std.mem.readInt(u64, bytes[96..104], .little);
    binding.space = std.mem.readInt(u64, bytes[104..112], .little);
    binding.generation = std.mem.readInt(u64, bytes[112..120], .little);
    binding.codec_version = std.mem.readInt(u32, bytes[120..124], .little);
    try validateBinding(binding, current);
    if (std.mem.allEqual(u8, &filter_digest, 0)) return error.InvalidBinding;
    if (!std.mem.eql(u8, bytes[144..176], &filter_digest)) return error.PolicyMismatch;
    if (candidates.len == 0) return error.InvalidCandidate;
    if (candidates.len > 64) return error.BudgetExceeded;
    try checkLimits(limits);
    const id_bytes = try checkCandidates(binding, candidates);
    const seed = std.mem.readInt(u64, bytes[124..132], .little);
    const n = bytes[132];
    if (seed == 0 or n == 0 or n > 64 or n != candidates.len or bytes[133] >= n or bytes[134] > 3) return error.InvalidGraph;
    var nodes: [64]Node = undefined;
    var offset: usize = header_bytes;
    for (nodes[0..n], 0..) |*node, i| {
        const fields = try take(body, &offset, 2);
        if (fields[0] > 3 or fields[1] == 0 or fields[1] > 160) return error.InvalidGraph;
        const id = try take(body, &offset, fields[1]);
        if (!std.unicode.utf8ValidateSlice(id) or (i > 0 and !std.mem.lessThan(u8, nodes[i - 1].id, id))) return error.InvalidGraph;
        const revision_bytes = try take(body, &offset, 8);
        const revision = std.mem.readInt(u64, revision_bytes[0..8], .little);
        if (revision == 0) return error.InvalidGraph;
        node.* = .{ .id = id, .revision = revision, .coordinates = &.{}, .level = fields[0], .degree = .{0} ** 4, .layer0 = .{0} ** 16, .upper = .{.{0} ** 8} ** 3 };
    }
    for (nodes[0..n]) |*node| {
        var found = false;
        for (candidates) |c| if (std.mem.eql(u8, node.id, c.id)) {
            if (node.revision != c.revision) return error.InvalidGraph;
            node.coordinates = c.coordinates;
            found = true;
            break;
        };
        if (!found) return error.InvalidGraph;
    }
    for (nodes[0..n]) |node| {
        const level = levelFor(seed, node.id);
        work.level_hashes += 1;
        if (level != node.level) return error.InvalidGraph;
    }
    var highest: u8 = 0;
    var entry: usize = 0;
    for (nodes[0..n], 0..) |node, i| if (node.level > highest) {
        highest = node.level;
        entry = i;
    };
    if (bytes[134] != highest or bytes[133] != entry) return error.InvalidGraph;
    for (nodes[0..n]) |*node| for (0..@as(usize, node.level) + 1) |l| {
        const degree = (try take(body, &offset, 1))[0];
        if (degree > cap(l)) return error.InvalidGraph;
        var available = false;
        for (nodes[0..n]) |other| if (other.level >= l and !std.mem.eql(u8, other.id, node.id)) {
            available = true;
        };
        if ((degree != 0) != available) return error.InvalidGraph;
        node.degree[l] = degree;
        const edges = try take(body, &offset, degree);
        for (edges, 0..) |e, k| if (e >= n or std.mem.eql(u8, nodes[e].id, node.id) or nodes[e].level < l or (k > 0 and edges[k - 1] >= e)) return error.InvalidGraph;
        @memcpy(neighbors(node, l)[0..degree], edges);
    };
    if (offset != body.len) return error.InvalidGraph;
    const borrowed: Graph = .{ .allocator = allocator, .binding = binding, .filter_digest = filter_digest, .seed = seed, .entry = bytes[133], .max_level = bytes[134], .nodes = nodes[0..n], .ids_buffer = &.{}, .coordinates_buffer = &.{} };
    try validate(&borrowed);
    work.counted_bytes = @as(usize, n) * @sizeOf(Node) + id_bytes + @as(usize, n) * binding.dimension * @sizeOf(f32);
    if (work.counted_bytes > limits.memory_bytes) return error.BudgetExceeded;
    var graph = try copyGraph(allocator, binding, filter_digest, seed, nodes[0..n], id_bytes);
    graph.entry = borrowed.entry;
    graph.max_level = borrowed.max_level;
    return graph;
}

test "checkLimits rejects exceeded budgets" {
    try checkLimits(.{});
    try std.testing.expectError(error.BudgetExceeded, checkLimits(.{ .memory_bytes = memory_cap_default + 1 }));
    try std.testing.expectError(error.BudgetExceeded, checkLimits(.{ .construction_distance_evaluations_max = construction_distance_evaluations_max + 1 }));
    try std.testing.expectError(error.BudgetExceeded, checkLimits(.{ .construction_edge_inspections_max = construction_edge_inspections_max + 1 }));
}
