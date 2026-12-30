//! Explicit experimental base-beam traversal of a trusted wholly authorized partition.
//! Arbitrary visibility subsets retain exact allowed-only fallback; no authority is minted.
const std = @import("std");
const b = @import("hnsw_counted_builder.zig");
const q = @import("hnsw_counted_query.zig");
const v = @import("vector_search.zig");
const s = @import("hnsw_counted_source.zig");
pub const Error = q.Error;
pub const Mode = enum { partition_base_beam };
pub const Route = enum { exact_fallback, partition_base_beam };
pub const Limits = struct { total_peak_limit: usize = s.peak_max, score_calls: u64, edge_inspections: u64, visited: u64, queue: u64, expansions: u64 };
pub const Work = struct { score_calls: u64 = 0, edge_inspections: u64 = 0, visited: u64 = 0, queue_insertions: u64 = 0, expansions: u64 = 0 };
pub const Outcome = struct { result: v.Result, route: Route, complete: bool, scored_nodes: usize, inspected_edges: u64 };
const Entry = struct { index: u16, score: f64 };
const Control = struct { graph: *b.Graph, work: *Work, limits: Limits, heap: []Entry, beam: []Entry, visited: []bool, coordinates: []f32, heap_len: usize = 0, beam_len: usize = 0 };
pub const Quote = struct { total: usize, frontier_bytes: usize, beam_bytes: usize, visited_bytes: usize, base_total: usize };
fn add(x: usize, y: usize) Error!usize {
    return std.math.add(usize, x, y) catch error.Overflow;
}
fn mul(x: usize, y: usize) Error!usize {
    return std.math.mul(usize, x, y) catch error.Overflow;
}
pub fn defaultLimits(n: usize) Error!Limits {
    if (n == 0 or n > 4096) return error.InvalidInput;
    return .{ .score_calls = @intCast(n), .edge_inspections = @intCast(try mul(n, 16)), .visited = @intCast(n), .queue = @intCast(n), .expansions = @intCast(n) };
}
fn validateLimits(n: usize, limits: Limits) Error!void {
    const max = try defaultLimits(n);
    if (limits.total_peak_limit > s.peak_max or limits.score_calls > max.score_calls or limits.edge_inspections > max.edge_inspections or limits.visited > max.visited or limits.queue > max.queue or limits.expansions > max.expansions) return error.InvalidLimits;
}
pub fn quote(graph: *const b.Graph, query: []const f32, allowed: []const q.Allowed, width: usize, limit: usize, limits: Limits, extra: usize) Error!Quote {
    const n = graph.nodes.len;
    try validateLimits(n, limits);
    if (limit == 0 or limit > 16 or width < limit or width == 0 or width > @min(n, 64)) return error.InvalidLimits;
    // Qualified query quote validates exact key/revision membership and source custody.
    const base = try q.quoteQuery(graph, allowed, query, extra, .{ .total_peak_limit = s.peak_max, .score_calls = 4096 });
    const frontier = try mul(n, @sizeOf(Entry));
    const beam = try mul(width, @sizeOf(Entry));
    const visited = try mul(n, @sizeOf(bool));
    const controls = @sizeOf(Control) + @sizeOf(Work) + @sizeOf(Outcome) + @sizeOf(Quote) + @sizeOf(Entry) + (@alignOf(Control) - 1) + (@alignOf(Work) - 1) + (@alignOf(Outcome) - 1) + (@alignOf(Quote) - 1) + 2 * (@alignOf(Entry) - 1);
    const total = try add(base.total, try add(try add(frontier, beam), try add(visited, controls)));
    if (total > limits.total_peak_limit) return error.BudgetExceeded;
    return .{ .total = total, .frontier_bytes = frontier, .beam_bytes = beam, .visited_bytes = visited, .base_total = base.total };
}
fn better(graph: *const b.Graph, x: Entry, y: Entry) bool {
    if (x.score == y.score) return std.mem.lessThan(u8, graph.nodes[x.index].id, graph.nodes[y.index].id);
    return if (graph.header.binding.metric == .squared_l2) x.score < y.score else x.score > y.score;
}
fn push(c: *Control, e: Entry) void {
    var i = c.heap_len;
    c.heap_len += 1;
    while (i > 0) {
        const p = (i - 1) / 2;
        if (!better(c.graph, e, c.heap[p])) break;
        c.heap[i] = c.heap[p];
        i = p;
    }
    c.heap[i] = e;
}
fn pop(c: *Control) Entry {
    const result = c.heap[0];
    c.heap_len -= 1;
    if (c.heap_len == 0) return result;
    const last = c.heap[c.heap_len];
    var i: usize = 0;
    while (i * 2 + 1 < c.heap_len) {
        var child = i * 2 + 1;
        if (child + 1 < c.heap_len and better(c.graph, c.heap[child + 1], c.heap[child])) child += 1;
        if (!better(c.graph, c.heap[child], last)) break;
        c.heap[i] = c.heap[child];
        i = child;
    }
    c.heap[i] = last;
    return result;
}
fn insertBeam(c: *Control, e: Entry) void {
    var p: usize = 0;
    while (p < c.beam_len and !better(c.graph, e, c.beam[p])) : (p += 1) {}
    if (p == c.beam.len) return;
    const next = @min(c.beam_len + 1, c.beam.len);
    var i = next - 1;
    while (i > p) : (i -= 1) c.beam[i] = c.beam[i - 1];
    c.beam[p] = e;
    c.beam_len = next;
}
fn visit(c: *Control, index: u16, query: []const f32) Error!void {
    if (c.visited[index]) return;
    if (c.work.visited >= c.limits.visited or c.work.score_calls >= c.limits.score_calls or c.work.queue_insertions >= c.limits.queue) return error.BudgetExceeded;
    const record = try c.graph.borrow.getInto(c.graph.header.binding, index, c.coordinates, c.graph.borrow.owner.read_ceiling);
    _ = record;
    c.work.score_calls += 1;
    const e: Entry = .{ .index = index, .score = try v.score(c.graph.header.binding.metric, query, c.coordinates) };
    c.visited[index] = true;
    c.work.visited += 1;
    c.work.queue_insertions += 1;
    push(c, e);
    insertBeam(c, e);
}
fn layerOffset(layer: usize) usize {
    return if (layer == 0) 0 else 16 + (layer - 1) * 8;
}
fn stored(c: *const Control, index: u16) ?f64 {
    var i: usize = 0;
    while (i < c.heap_len) : (i += 1) if (c.heap[i].index == index) return c.heap[i].score;
    return null;
}
fn room(c: *const Control, index: u16) bool {
    if (c.visited[index]) return true;
    return c.work.visited < c.limits.visited and c.work.score_calls < c.limits.score_calls and c.work.queue_insertions < c.limits.queue;
}
/// Greedy search on layers max_level..1 of an already wholly allowed partition. Layer 0 stays with the base beam. Yields before a quota refusal so earlier visits remain a beam result. Does not copy a coordinate the visit gate rejects.
fn descend(c: *Control, query: []const f32) Error!void {
    var current = c.graph.header.entry;
    var layer: usize = c.graph.header.max_level;
    while (layer > 0) {
        while (true) {
            const node = c.graph.nodes[current];
            const offset = layerOffset(layer);
            var best = current;
            var best_score = stored(c, current) orelse return error.InvalidInput;
            var i: usize = 0;
            while (i < node.degrees[layer]) : (i += 1) {
                if (c.work.edge_inspections >= c.limits.edge_inspections) return;
                const index = node.edges[offset + i];
                if (index >= c.graph.nodes.len) return error.InvalidInput;
                c.work.edge_inspections += 1;
                if (!room(c, index)) return;
                try visit(c, index, query);
                const score = stored(c, index) orelse return error.InvalidInput;
                if (better(c.graph, .{ .index = index, .score = score }, .{ .index = best, .score = best_score })) {
                    best = index;
                    best_score = score;
                }
            }
            if (best == current) break;
            current = best;
        }
        layer -= 1;
    }
}
pub fn search(graph: *b.Graph, requested: v.Binding, current: v.Binding, filter: [32]u8, query: []const f32, allowed: []const q.Allowed, result_limit: usize, mode: Mode, width: usize, limits: Limits, extra: usize, work: *Work) Error!Outcome {
    work.* = .{};
    _ = mode;
    _ = try v.search(requested, current, query, &.{}, result_limit);
    if (!std.meta.eql(requested, graph.header.binding) or !std.mem.eql(u8, &filter, &graph.header.filter_digest)) return error.InvalidBinding;
    try validateLimits(graph.nodes.len, limits);
    if (graph.borrow.owner.protected) {
        for (allowed) |item| _ = try q.classifySealed(graph, item);
        const bits = graph.borrow.owner.query_allowed;
        if (bits.len != graph.nodes.len) return error.PartitionRefused;
        for (bits) |bit| if (!bit) return error.PartitionRefused;
    }
    _ = try q.quoteQuery(graph, allowed, query, extra, .{ .total_peak_limit = limits.total_peak_limit, .score_calls = 4096 });
    if (allowed.len != graph.nodes.len) {
        var exact: q.Work = .{};
        defer {
            work.score_calls = exact.score_calls;
        }
        const result = try q.search(graph, requested, current, filter, query, allowed, result_limit, .{ .total_peak_limit = limits.total_peak_limit, .score_calls = limits.score_calls }, extra, &exact);
        work.score_calls = exact.score_calls;
        return .{ .result = result, .route = .exact_fallback, .complete = true, .scored_nodes = result.evaluated, .inspected_edges = 0 };
    }
    _ = try quote(graph, query, allowed, width, result_limit, limits, extra);
    // Complete unique validated membership, not a caller boolean, establishes no denied nodes.
    const a = graph.allocator;
    const heap = try a.alloc(Entry, graph.nodes.len);
    defer a.free(heap);
    const beam = try a.alloc(Entry, width);
    defer a.free(beam);
    const visited = try a.alloc(bool, graph.nodes.len);
    defer a.free(visited);
    @memset(visited, false);
    const coordinates = try a.alloc(f32, query.len);
    defer a.free(coordinates);
    var control: Control = .{ .graph = graph, .work = work, .limits = limits, .heap = heap, .beam = beam, .visited = visited, .coordinates = coordinates };
    try visit(&control, graph.header.entry, query);
    if (graph.header.max_level > 0) try descend(&control, query);
    while (control.heap_len > 0) {
        if (control.beam_len == width and !better(graph, control.heap[0], control.beam[control.beam_len - 1])) break;
        if (work.expansions >= limits.expansions) return error.BudgetExceeded;
        const e = pop(&control);
        work.expansions += 1;
        const node = graph.nodes[e.index];
        for (node.edges[0..node.degrees[0]]) |index| {
            if (work.edge_inspections >= limits.edge_inspections) return error.BudgetExceeded;
            work.edge_inspections += 1;
            if (index >= graph.nodes.len) return error.InvalidInput;
            try visit(&control, index, query);
        }
    }
    var result: v.Result = .{ .binding = requested, .evaluated = @intCast(work.score_calls) };
    for (control.beam[0..@min(control.beam_len, result_limit)]) |e| {
        result.hits[result.count] = .{ .id = graph.nodes[e.index].id, .revision = graph.nodes[e.index].revision, .score = e.score };
        result.count += 1;
    }
    return .{ .result = result, .route = .partition_base_beam, .complete = work.score_calls == graph.nodes.len, .scored_nodes = @intCast(work.score_calls), .inspected_edges = work.edge_inspections };
}
pub const PermittedRoute = enum { permitted_beam, exact_fallback };
pub const PermittedOutcome = struct { result: v.Result, route: PermittedRoute, complete: bool, scored_nodes: usize, inspected_edges: u64, frontier_len: usize };
pub const PermittedQuote = struct { total: usize, frontier_bytes: usize, beam_bytes: usize, flag_bytes: usize, score_bytes: usize, base_total: usize };
const PermittedControl = struct { graph: *b.Graph, work: *Work, limits: Limits, frontier: []Entry, beam: []Entry, visited: []bool, permitted: []bool, base_expanded: []bool, scores: []f64, coordinates: []f32, frontier_len: usize = 0, beam_len: usize = 0 };
pub fn quotePermitted(graph: *const b.Graph, query: []const f32, allowed: []const q.Allowed, width: usize, limit: usize, limits: Limits, extra: usize) Error!PermittedQuote {
    const n = graph.nodes.len;
    try validateLimits(n, limits);
    if (limit == 0 or limit > 16 or width < limit or width == 0 or width > @min(n, 64)) return error.InvalidLimits;
    const base = try q.quoteQuery(graph, allowed, query, extra, .{ .total_peak_limit = s.peak_max, .score_calls = 4096 });
    const frontier = try mul(width, @sizeOf(Entry));
    const beam = try mul(width, @sizeOf(Entry));
    const flags = try mul(n, 3 * @sizeOf(bool));
    const scores = try mul(n, @sizeOf(f64));
    const controls = @sizeOf(PermittedControl) + @sizeOf(Work) + @sizeOf(PermittedOutcome) + @sizeOf(PermittedQuote) + @sizeOf(Entry) + (@alignOf(PermittedControl) - 1) + (@alignOf(Work) - 1) + (@alignOf(PermittedOutcome) - 1) + (@alignOf(PermittedQuote) - 1) + (@alignOf(Entry) - 1) + (@alignOf(f64) - 1);
    const total = try add(base.total, try add(try add(try add(frontier, beam), flags), try add(scores, controls)));
    if (total > limits.total_peak_limit) return error.BudgetExceeded;
    return .{ .total = total, .frontier_bytes = frontier, .beam_bytes = beam, .flag_bytes = flags, .score_bytes = scores, .base_total = base.total };
}
fn readScore(c: *PermittedControl, index: u16, query: []const f32) Error!f64 {
    if (c.visited[index]) return c.scores[index];
    if (c.work.visited >= c.limits.visited or c.work.score_calls >= c.limits.score_calls) return error.BudgetExceeded;
    _ = try c.graph.borrow.getInto(c.graph.header.binding, index, c.coordinates, c.graph.borrow.owner.read_ceiling);
    const score = try v.score(c.graph.header.binding.metric, query, c.coordinates);
    c.work.score_calls += 1;
    c.visited[index] = true;
    c.work.visited += 1;
    c.scores[index] = score;
    return score;
}
fn offerBeam(c: *PermittedControl, e: Entry) void {
    var p: usize = 0;
    while (p < c.beam_len and !better(c.graph, e, c.beam[p])) : (p += 1) {}
    if (p == c.beam.len) return;
    const next = @min(c.beam_len + 1, c.beam.len);
    var i = next - 1;
    while (i > p) : (i -= 1) c.beam[i] = c.beam[i - 1];
    c.beam[p] = e;
    c.beam_len = next;
}
fn inFrontier(c: *const PermittedControl, index: u16) bool {
    var i: usize = 0;
    while (i < c.frontier_len) : (i += 1) if (c.frontier[i].index == index) return true;
    return false;
}
fn bestAt(c: *const PermittedControl) usize {
    var best: usize = 0;
    var i: usize = 1;
    while (i < c.frontier_len) : (i += 1) {
        if (better(c.graph, c.frontier[i], c.frontier[best])) best = i;
    }
    return best;
}
fn worstAt(c: *const PermittedControl) usize {
    var worst: usize = 0;
    var i: usize = 1;
    while (i < c.frontier_len) : (i += 1) {
        if (better(c.graph, c.frontier[worst], c.frontier[i])) worst = i;
    }
    return worst;
}
fn popAt(c: *PermittedControl, at: usize) Entry {
    const result = c.frontier[at];
    c.frontier_len -= 1;
    c.frontier[at] = c.frontier[c.frontier_len];
    return result;
}
fn enqueue(c: *PermittedControl, e: Entry) Error!void {
    if (c.frontier_len == c.frontier.len) {
        const at = worstAt(c);
        if (!better(c.graph, e, c.frontier[at])) return;
        if (c.work.queue_insertions >= c.limits.queue) return error.BudgetExceeded;
        c.frontier[at] = e;
        c.work.queue_insertions += 1;
        return;
    }
    if (c.work.queue_insertions >= c.limits.queue) return error.BudgetExceeded;
    c.frontier[c.frontier_len] = e;
    c.frontier_len += 1;
    c.work.queue_insertions += 1;
}
// Occupancy and tail are the beam state before offerBeam. A width-1 replacement is still eligible.
fn admit(c: *PermittedControl, index: u16, query: []const f32, queue: bool, offered: *u64) Error!Entry {
    const was = c.visited[index];
    const score = try readScore(c, index, query);
    const candidate: Entry = .{ .index = index, .score = score };
    const occupancy = c.beam_len;
    const eligible = occupancy < c.beam.len or better(c.graph, candidate, c.beam[occupancy - 1]);
    if (!was) {
        offerBeam(c, candidate);
        offered.* += 1;
    }
    if (queue and !c.base_expanded[index] and !inFrontier(c, index) and eligible) try enqueue(c, candidate);
    return candidate;
}
fn descendPermitted(c: *PermittedControl, query: []const f32, offered: *u64) Error!u16 {
    var current = c.graph.header.entry;
    var layer: usize = c.graph.header.max_level;
    while (layer > 0) {
        while (true) {
            if (!c.visited[current]) return error.InvalidInput;
            const node = c.graph.nodes[current];
            const offset = layerOffset(layer);
            var best = current;
            var best_score = c.scores[current];
            var i: usize = 0;
            while (i < node.degrees[layer]) : (i += 1) {
                if (c.work.edge_inspections >= c.limits.edge_inspections) return error.BudgetExceeded;
                const index = node.edges[offset + i];
                if (index >= c.graph.nodes.len) return error.InvalidInput;
                c.work.edge_inspections += 1;
                if (!c.permitted[index] or c.base_expanded[index]) continue;
                var seen: Entry = undefined;
                if (c.visited[index]) {
                    seen = .{ .index = index, .score = c.scores[index] };
                } else seen = try admit(c, index, query, false, offered);
                if (better(c.graph, seen, .{ .index = best, .score = best_score })) {
                    best = index;
                    best_score = seen.score;
                }
            }
            if (best == current) break;
            current = best;
        }
        layer -= 1;
    }
    return current;
}
fn resetFrontier(c: *PermittedControl, index: u16) Error!void {
    if (!c.visited[index]) return error.InvalidInput;
    const entry: Entry = .{ .index = index, .score = c.scores[index] };
    if (c.frontier_len == 1 and c.frontier[0].index == index) {
        c.frontier[0] = entry;
        return;
    }
    if (c.work.queue_insertions >= c.limits.queue) return error.BudgetExceeded;
    c.frontier[0] = entry;
    c.frontier_len = 1;
    c.work.queue_insertions += 1;
}
fn expandBase(c: *PermittedControl, query: []const f32, offered: *u64) Error!void {
    while (c.frontier_len > 0) {
        const at = bestAt(c);
        const head = c.frontier[at];
        if (c.beam_len == c.beam.len and better(c.graph, c.beam[c.beam_len - 1], head)) break;
        if (c.work.expansions >= c.limits.expansions) return error.BudgetExceeded;
        const popped = popAt(c, at);
        c.base_expanded[popped.index] = true;
        c.work.expansions += 1;
        const node = c.graph.nodes[popped.index];
        var i: usize = 0;
        while (i < node.degrees[0]) : (i += 1) {
            if (c.work.edge_inspections >= c.limits.edge_inspections) return error.BudgetExceeded;
            const index = node.edges[i];
            if (index >= c.graph.nodes.len) return error.InvalidInput;
            c.work.edge_inspections += 1;
            if (!c.permitted[index] or c.base_expanded[index] or inFrontier(c, index)) continue;
            _ = try admit(c, index, query, true, offered);
        }
    }
}
pub fn searchPermitted(graph: *b.Graph, requested: v.Binding, current: v.Binding, filter: [32]u8, query: []const f32, allowed: []const q.Allowed, result_limit: usize, width: usize, limits: Limits, extra: usize, work: *Work) Error!PermittedOutcome {
    work.* = .{};
    _ = try v.search(requested, current, query, &.{}, result_limit);
    if (!std.meta.eql(requested, graph.header.binding) or !std.mem.eql(u8, &filter, &graph.header.filter_digest)) return error.InvalidBinding;
    try validateLimits(graph.nodes.len, limits);
    var entry_listed = false;
    for (allowed) |item| {
        const index = try q.classifySealed(graph, item);
        if (index == graph.header.entry) entry_listed = true;
    }
    _ = try q.quoteQuery(graph, allowed, query, extra, .{ .total_peak_limit = limits.total_peak_limit, .score_calls = 4096 });
    if (allowed.len == 0 or !entry_listed) {
        var exact: q.Work = .{};
        const result = try q.search(graph, requested, current, filter, query, allowed, result_limit, .{ .total_peak_limit = limits.total_peak_limit, .score_calls = limits.score_calls }, extra, &exact);
        work.score_calls = exact.score_calls;
        return .{ .result = result, .route = .exact_fallback, .complete = true, .scored_nodes = result.evaluated, .inspected_edges = 0, .frontier_len = 0 };
    }
    _ = try quotePermitted(graph, query, allowed, width, result_limit, limits, extra);
    const a = graph.allocator;
    const n = graph.nodes.len;
    const frontier = try a.alloc(Entry, width);
    defer a.free(frontier);
    const beam = try a.alloc(Entry, width);
    defer a.free(beam);
    const visited = try a.alloc(bool, n);
    defer a.free(visited);
    const permitted = try a.alloc(bool, n);
    defer a.free(permitted);
    const expanded = try a.alloc(bool, n);
    defer a.free(expanded);
    const scores = try a.alloc(f64, n);
    defer a.free(scores);
    const coordinates = try a.alloc(f32, query.len);
    defer a.free(coordinates);
    @memset(visited, false);
    @memset(permitted, false);
    @memset(expanded, false);
    for (allowed) |item| {
        permitted[(try q.classifySealed(graph, item))] = true;
    }
    var control: PermittedControl = .{ .graph = graph, .work = work, .limits = limits, .frontier = frontier, .beam = beam, .visited = visited, .permitted = permitted, .base_expanded = expanded, .scores = scores, .coordinates = coordinates };
    var offered: u64 = 0;
    _ = try admit(&control, graph.header.entry, query, true, &offered);
    // Upper descent scores into the cache and the beam. It does not queue or set base_expanded.
    if (graph.header.max_level > 0) {
        const selected = try descendPermitted(&control, query, &offered);
        try resetFrontier(&control, selected);
    }
    try expandBase(&control, query, &offered);
    var permitted_count: u64 = 0;
    for (control.permitted) |bit| {
        if (bit) permitted_count += 1;
    }
    var result: v.Result = .{ .binding = requested, .evaluated = @intCast(work.score_calls) };
    for (control.beam[0..@min(control.beam_len, result_limit)]) |item| {
        result.hits[result.count] = .{ .id = graph.nodes[item.index].id, .revision = graph.nodes[item.index].revision, .score = item.score };
        result.count += 1;
    }
    return .{ .result = result, .route = .permitted_beam, .complete = work.score_calls == permitted_count and offered == work.score_calls, .scored_nodes = @intCast(work.score_calls), .inspected_edges = work.edge_inspections, .frontier_len = control.frontier_len };
}
pub fn currentSearchPermitted(generation: *b.Generation, requested: v.Binding, current: v.Binding, filter: [32]u8, query: []const f32, allowed: []const q.Allowed, result_limit: usize, width: usize, limits: Limits, extra: usize, work: *Work) Error!PermittedOutcome {
    work.* = .{};
    _ = try v.search(requested, current, query, &.{}, result_limit);
    const graph = generation.graph orelse return error.StaleGeneration;
    if (!std.meta.eql(requested, graph.header.binding) or !std.mem.eql(u8, &filter, &graph.header.filter_digest)) return error.InvalidBinding;
    if (!generation.fence or generation.accepted_generation == null or generation.accepted_generation.? != generation.store_generation) return error.StaleGeneration;
    return searchPermitted(graph, requested, current, filter, query, allowed, result_limit, width, limits, extra, work);
}
