//! Exact allowed-only scan over a graph's existing immutable source borrow.
//! Caller binding and backing-capacity custody remain trusted internal obligations.
const std = @import("std");
const b = @import("hnsw_counted_builder.zig");
const s = @import("hnsw_counted_source.zig");
const v = @import("vector_search.zig");
pub const Error = b.Error;
pub const Allowed = struct { id: []const u8, revision: u64 };
pub const Limits = struct { total_peak_limit: usize = s.peak_max, score_calls: u64 = 4096 };
pub const Work = struct { score_calls: u64 = 0 };
pub const Quote = struct { total: usize, mapping_bytes: usize, sort_bytes: usize, coordinate_bytes: usize, control: usize, alignment: usize };
const Control = struct { graph: *b.Graph, work: *Work, limit: usize, limits: Limits };
fn add(x: usize, y: usize) Error!usize {
    return std.math.add(usize, x, y) catch error.Overflow;
}
fn mul(x: usize, y: usize) Error!usize {
    return std.math.mul(usize, x, y) catch error.Overflow;
}
fn owner(graph: *const b.Graph) Error!*s.Snapshot {
    const source = graph.borrow.owner;
    if (graph.borrow.released or source.closed or source.borrows != 1) return error.InvalidBorrow;
    if (!std.meta.eql(source.binding, graph.header.binding) or !std.mem.eql(u8, &source.filter, &graph.header.filter_digest) or graph.nodes.len != source.revisions.len) return error.InvalidBinding;
    for (graph.nodes, 0..) |node, i| {
        if (node.revision != source.revisions[i] or !std.mem.eql(u8, node.id, source.ids[source.offsets[i]..source.offsets[i + 1]])) return error.InvalidBinding;
    }
    return source;
}
fn indexOf(graph: *const b.Graph, a: Allowed) Error!u16 {
    if (a.id.len == 0 or a.id.len > 160 or a.revision == 0 or !std.unicode.utf8ValidateSlice(a.id)) return error.InvalidCandidate;
    var lo: usize = 0;
    var hi = graph.nodes.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const node = graph.nodes[mid];
        switch (std.mem.order(u8, node.id, a.id)) {
            .lt => lo = mid + 1,
            .gt => hi = mid,
            .eq => {
                if (node.revision != a.revision) return error.InvalidCandidate;
                return @intCast(mid);
            },
        }
    }
    return error.InvalidCandidate;
}
pub fn quoteQuery(graph: *const b.Graph, allowed: []const Allowed, query: []const f32, extra_retained_bytes: usize, limits: Limits) Error!Quote {
    const source = try owner(graph);
    if (limits.total_peak_limit > s.peak_max or limits.score_calls > 4096) return error.InvalidLimits;
    if (allowed.len > 4096 or allowed.len > limits.score_calls) return error.BudgetExceeded;
    if (query.len != source.binding.dimension) return error.DimensionMismatch;
    var minimum = try add(try mul(allowed.len, @sizeOf(Allowed)), try mul(query.len, 4));
    for (allowed, 0..) |a, i| {
        minimum = try add(minimum, a.id.len);
        _ = try indexOf(graph, a);
        for (allowed[0..i]) |prior| if (std.mem.eql(u8, a.id, prior.id)) return error.InvalidCandidate;
    }
    if (extra_retained_bytes < minimum) return error.InvalidInput;
    for (query) |x| if (!std.math.isFinite(x)) return error.NonFinite;
    if (source.binding.metric == .cosine) _ = try v.score(.cosine, query, query);
    const calls = std.math.add(u64, source.calls, @intCast(allowed.len)) catch return error.Overflow;
    const bytes = std.math.add(u64, source.copied_bytes, @intCast(try mul(allowed.len, try mul(query.len, 4)))) catch return error.Overflow;
    if (calls > source.read_ceiling.calls or bytes > source.read_ceiling.bytes) return error.ReadBudget;
    const mapping = try mul(allowed.len, @sizeOf(u16));
    const coordinates = try mul(query.len, 4);
    const control = @sizeOf(v.Result) + @sizeOf(Work) + @sizeOf(Control) + @sizeOf(Quote);
    const alignment = 2 * (@alignOf(u16) - 1) + (@alignOf(f32) - 1) + (@alignOf(v.Result) - 1) + (@alignOf(Work) - 1) + (@alignOf(Control) - 1) + (@alignOf(Quote) - 1);
    const total = try add(try add(graph.admitted_peak, extra_retained_bytes), try add(try add(mapping, mapping), try add(coordinates, control + alignment)));
    if (total > limits.total_peak_limit) return error.BudgetExceeded;
    return .{ .total = total, .mapping_bytes = mapping, .sort_bytes = mapping, .coordinate_bytes = coordinates, .control = control, .alignment = alignment };
}
fn before(metric: v.Metric, x: v.Hit, y: v.Hit) bool {
    if (x.score == y.score) return std.mem.lessThan(u8, x.id, y.id);
    return if (metric == .squared_l2) x.score < y.score else x.score > y.score;
}
fn locate(graph: *const b.Graph, item: Allowed) Error!?u16 {
    if (item.id.len == 0 or item.id.len > 160 or item.revision == 0 or !std.unicode.utf8ValidateSlice(item.id)) return error.InvalidCandidate;
    var lo: usize = 0;
    var hi = graph.nodes.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const node = graph.nodes[mid];
        switch (std.mem.order(u8, node.id, item.id)) {
            .lt => lo = mid + 1,
            .gt => hi = mid,
            .eq => {
                if (node.revision != item.revision) return error.InvalidCandidate;
                return @intCast(mid);
            },
        }
    }
    return null;
}
fn absent(found: ?u16) Error!u16 {
    return found orelse error.PartitionRefused;
}
/// Sealed classification: lexical, revision, absent, then query denial. No caller grant table.
pub fn classifySealed(graph: *const b.Graph, item: Allowed) Error!u16 {
    const index = try absent(try locate(graph, item));
    const src = graph.borrow.owner;
    const at = @as(usize, index);
    if (src.protected and (at >= src.query_allowed.len or !src.query_allowed[at])) return error.PartitionRefused;
    return index;
}
pub fn search(graph: *b.Graph, requested: v.Binding, current: v.Binding, filter: [32]u8, query: []const f32, allowed: []const Allowed, result_limit: usize, limits: Limits, extra_retained_bytes: usize, work: *Work) Error!v.Result {
    work.* = .{};
    // Reuse qualified binding/query policy without inspecting any candidate coordinates.
    _ = try v.search(requested, current, query, &.{}, result_limit);
    if (!std.meta.eql(requested, graph.header.binding) or !std.mem.eql(u8, &filter, &graph.header.filter_digest)) return error.InvalidBinding;
    if (graph.borrow.owner.protected) {
        for (allowed) |item| _ = try classifySealed(graph, item);
    }
    _ = try quoteQuery(graph, allowed, query, extra_retained_bytes, limits);
    const a = graph.allocator;
    const mapping = try a.alloc(u16, allowed.len);
    defer a.free(mapping);
    const sorted = try a.alloc(u16, allowed.len);
    defer a.free(sorted);
    const coordinates = try a.alloc(f32, query.len);
    defer a.free(coordinates);
    for (allowed, 0..) |item, i| {
        mapping[i] = try indexOf(graph, item);
        sorted[i] = mapping[i];
    }
    const less = struct {
        fn call(g: *const b.Graph, x: u16, y: u16) bool {
            return std.mem.lessThan(u8, g.nodes[x].id, g.nodes[y].id);
        }
    }.call;
    std.mem.sort(u16, sorted, graph, less);
    var result: v.Result = .{ .binding = requested };
    for (sorted) |index| {
        if (work.score_calls >= limits.score_calls) return error.BudgetExceeded;
        const record = try graph.borrow.getInto(requested, index, coordinates, graph.borrow.owner.read_ceiling);
        work.score_calls += 1;
        const hit: v.Hit = .{ .id = record.id, .revision = record.revision, .score = try v.score(requested.metric, query, coordinates) };
        result.evaluated += 1;
        var position: usize = 0;
        while (position < result.count and !before(requested.metric, hit, result.hits[position])) : (position += 1) {}
        if (position == result_limit) continue;
        const next = @min(result.count + 1, result_limit);
        var at = next - 1;
        while (at > position) : (at -= 1) result.hits[at] = result.hits[at - 1];
        result.hits[position] = hit;
        result.count = next;
    }
    return result;
}
pub fn searchPartition(graph: *b.Graph, requested: v.Binding, current: v.Binding, filter: [32]u8, query: []const f32, identities: []const Allowed, result_limit: usize, limits: Limits, extra_retained_bytes: usize, work: *Work) Error!v.Result {
    work.* = .{};
    _ = try v.search(requested, current, query, &.{}, result_limit);
    if (!std.meta.eql(requested, graph.header.binding) or !std.mem.eql(u8, &filter, &graph.header.filter_digest)) return error.InvalidBinding;
    for (identities) |item| _ = try absent(try locate(graph, item));
    if (graph.borrow.owner.protected) {
        for (identities) |item| _ = try classifySealed(graph, item);
    }
    return search(graph, requested, current, filter, query, identities, result_limit, limits, extra_retained_bytes, work);
}
pub fn readGrant(graph: *b.Graph, id: []const u8, revision: u64, out: []f32) Error!s.Record {
    const index = try absent(try locate(graph, .{ .id = id, .revision = revision }));
    return graph.borrow.getInto(graph.header.binding, index, out, graph.borrow.owner.read_ceiling);
}
pub fn currentSearch(generation: *b.Generation, requested: v.Binding, current: v.Binding, filter: [32]u8, query: []const f32, result_limit: usize, limits: Limits, extra_retained_bytes: usize, work: *Work) Error!v.Result {
    work.* = .{};
    _ = try v.search(requested, current, query, &.{}, result_limit);
    const graph = generation.graph orelse return error.StaleGeneration;
    if (!std.meta.eql(requested, graph.header.binding) or !std.mem.eql(u8, &filter, &graph.header.filter_digest)) return error.InvalidBinding;
    if (!generation.fence or generation.accepted_generation == null or generation.accepted_generation.? != generation.store_generation) return error.StaleGeneration;
    const src = graph.borrow.owner;
    var count: usize = 0;
    for (0..graph.nodes.len) |i| {
        if (src.protected and (i >= src.query_allowed.len or !src.query_allowed[i])) continue;
        count += 1;
    }
    if (count == 0) return .{ .binding = requested };
    const rows = try graph.allocator.alloc(Allowed, count);
    defer graph.allocator.free(rows);
    var n: usize = 0;
    for (graph.nodes, 0..) |node, i| {
        if (src.protected and (i >= src.query_allowed.len or !src.query_allowed[i])) continue;
        rows[n] = .{ .id = node.id, .revision = node.revision };
        n += 1;
    }
    return search(graph, requested, current, filter, query, rows, result_limit, limits, extra_retained_bytes, work);
}
