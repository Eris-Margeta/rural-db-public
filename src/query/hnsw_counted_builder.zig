//! Tiny-qualified deterministic profile-2 builder. No pair table or publication authority.
const std = @import("std");
const v = @import("vector_search.zig");
const h = @import("hnsw.zig");
const c = @import("hnsw_counted_codec.zig");
const s = @import("hnsw_counted_source.zig");
pub const Error = s.Error || c.Error || v.Error || error{ PartitionRefused, PartitionReadAfterRefusal, Conflict, StaleGeneration };
pub const Limits = struct { total_peak_limit: usize = s.peak_max, distance_calls: u64 = 35545088, edge_inspections: u64 = 35545088 };
pub const Work = struct { distance_calls: u64 = 0, edge_inspections: u64 = 0 };
pub const Quote = struct { total: usize, encoder_capacity: usize, distance_bound: u64, source_calls: u64, source_bytes: u64 };
const Scratch = struct { left: [256]f32 = undefined, right: [256]f32 = undefined, indices: [17]u16 = undefined, scores: [17]f64 = undefined };
pub const Graph = struct {
    allocator: std.mem.Allocator,
    borrow: s.Borrow,
    nodes: []c.Node,
    header: c.Header,
    encoder_capacity: usize,
    admitted_peak: usize,
    other_retained_bytes: usize,
    pub fn deinit(self: *Graph) void {
        self.allocator.free(self.nodes);
        self.borrow.release() catch unreachable;
        self.* = undefined;
    }
    pub fn encode(self: *const Graph, out: []u8) Error![]u8 {
        if (out.len > self.encoder_capacity) return error.InvalidLimits;
        return c.encode(self.header, self.nodes, out);
    }
};
fn add(a: usize, b: usize) Error!usize {
    return std.math.add(usize, a, b) catch error.Overflow;
}
fn mul(a: usize, b: usize) Error!usize {
    return std.math.mul(usize, a, b) catch error.Overflow;
}
pub fn quoteBuild(source: *const s.Snapshot, limits: Limits, other_retained_bytes: usize) Error!Quote {
    if (source.closed) return error.Closed;
    if (source.borrows != 0) return error.Busy;
    if (limits.total_peak_limit > s.peak_max or limits.distance_calls > 35545088 or limits.edge_inspections > 35545088) return error.InvalidLimits;
    const n = source.revisions.len;
    if (n == 0 or n > 4096) return error.InvalidInput;
    const pairs = try mul(n, n - 1) / 2;
    const calls = try add(try mul(pairs, 4), try mul(n, 16 * 17 + 3 * 8 * 9));
    const source_calls = try mul(calls, 2);
    const source_bytes = try mul(source_calls, try mul(source.binding.dimension, 4));
    const total_calls = std.math.add(u64, source.calls, @intCast(source_calls)) catch return error.Overflow;
    const total_bytes = std.math.add(u64, source.copied_bytes, @intCast(source_bytes)) catch return error.Overflow;
    if (total_calls > source.read_ceiling.calls or total_bytes > source.read_ceiling.bytes) return error.ReadBudget;
    const encoded = try c.encodedLen(n);
    const total = try add(try add(source.admitted_peak, other_retained_bytes), try graphBytes(n));
    if (total > limits.total_peak_limit) return error.BudgetExceeded;
    return .{ .total = total, .encoder_capacity = encoded, .distance_bound = @intCast(calls), .source_calls = @intCast(source_calls), .source_bytes = @intCast(source_bytes) };
}
fn start(layer: usize) usize {
    return if (layer == 0) 0 else 16 + (layer - 1) * 8;
}
fn cap(layer: usize) usize {
    return if (layer == 0) 16 else 8;
}
const Construction = struct {
    graph: *Graph,
    scratch: *Scratch,
    limits: Limits,
    work: *Work,
    fn inspect(self: *Construction) Error!void {
        if (self.work.edge_inspections >= self.limits.edge_inspections) return error.BudgetExceeded;
        self.work.edge_inspections += 1;
    }
    fn score(self: *Construction, x: u16, y: u16) Error!f64 {
        if (self.work.distance_calls >= self.limits.distance_calls) return error.BudgetExceeded;
        const owner = self.graph.borrow.owner;
        const dim = owner.binding.dimension;
        _ = try self.graph.borrow.getInto(owner.binding, x, self.scratch.left[0..dim], owner.read_ceiling);
        _ = try self.graph.borrow.getInto(owner.binding, y, self.scratch.right[0..dim], owner.read_ceiling);
        self.work.distance_calls += 1;
        return v.score(owner.binding.metric, self.scratch.left[0..dim], self.scratch.right[0..dim]);
    }
    fn before(self: *Construction, value: f64, index: u16, prior: f64, prior_index: u16) bool {
        if (value == prior) return std.mem.lessThan(u8, self.graph.nodes[index].id, self.graph.nodes[prior_index].id);
        return if (self.graph.header.binding.metric == .squared_l2) value < prior else value > prior;
    }
    fn insert(self: *Construction, index: u16, value: f64, length: *usize, maximum: usize) void {
        var position: usize = 0;
        while (position < length.* and !self.before(value, index, self.scratch.scores[position], self.scratch.indices[position])) : (position += 1) {}
        if (position >= maximum) return;
        const next = @min(length.* + 1, maximum);
        var at = next - 1;
        while (at > position) : (at -= 1) {
            self.scratch.indices[at] = self.scratch.indices[at - 1];
            self.scratch.scores[at] = self.scratch.scores[at - 1];
        }
        self.scratch.indices[position] = index;
        self.scratch.scores[position] = value;
        length.* = next;
    }
    fn prune(self: *Construction, center: u16, new_index: u16, layer: usize) Error!void {
        const row = &self.graph.nodes[center];
        const offset = start(layer);
        const maximum = cap(layer);
        var candidates: [17]u16 = undefined;
        const prior: usize = row.degrees[layer];
        @memcpy(candidates[0..prior], row.edges[offset..][0..prior]);
        candidates[prior] = new_index;
        var length: usize = 0;
        for (candidates[0 .. prior + 1]) |index| {
            try self.inspect();
            const value = try self.score(center, index);
            self.insert(index, value, &length, maximum);
        }
        @memset(row.edges[offset..][0..maximum], 0);
        @memcpy(row.edges[offset..][0..length], self.scratch.indices[0..length]);
        row.degrees[layer] = @intCast(length);
    }
    fn addNode(self: *Construction, index: u16) Error!void {
        for (0..@as(usize, self.graph.nodes[index].level) + 1) |layer| {
            var length: usize = 0;
            for (0..index) |j| {
                try self.inspect();
                if (self.graph.nodes[j].level < layer) continue;
                const value = try self.score(index, @intCast(j));
                self.insert(@intCast(j), value, &length, cap(layer));
            }
            const offset = start(layer);
            const row = &self.graph.nodes[index];
            row.degrees[layer] = @intCast(length);
            @memcpy(row.edges[offset..][0..length], self.scratch.indices[0..length]);
            // The chosen list lives in the new row, separate from reused pruning scratch.
            for (0..length) |j| try self.prune(row.edges[offset + j], index, layer);
        }
    }
};
fn graphBytes(n: usize) Error!usize {
    const alignment = (@alignOf(c.Node) - 1) + (@alignOf(Scratch) - 1) + (@alignOf(Graph) - 1) + (@alignOf(Work) - 1) + (@alignOf(Construction) - 1) + (@alignOf([17]u16) - 1);
    return add(try add(try mul(n, @sizeOf(c.Node)), try c.encodedLen(n)), @sizeOf(Scratch) + @sizeOf(Graph) + @sizeOf(s.Borrow) + @sizeOf(Work) + @sizeOf(Construction) + @sizeOf([17]u16) + alignment);
}
pub fn build(a: std.mem.Allocator, source: *s.Snapshot, seed: u64, limits: Limits, other_retained_bytes: usize, work: *Work) Error!Graph {
    work.* = .{};
    if (seed == 0) return error.InvalidInput;
    const quote = try quoteBuild(source, limits, other_retained_bytes);
    var borrow = try source.acquire();
    errdefer borrow.release() catch unreachable;
    const nodes = try a.alloc(c.Node, source.revisions.len);
    errdefer a.free(nodes);
    const scratch = try a.create(Scratch);
    defer a.destroy(scratch);
    var entry: u16 = 0;
    var maximum: u8 = 0;
    for (nodes, 0..) |*node, i| {
        const id = source.ids[source.offsets[i]..source.offsets[i + 1]];
        const level = h.levelFor(seed, id);
        node.* = .{ .id = id, .revision = source.revisions[i], .level = level, .degrees = .{0} ** 4, .edges = .{0} ** 40 };
        if (level > maximum) {
            maximum = level;
            entry = @intCast(i);
        }
    }
    var graph: Graph = .{ .allocator = a, .borrow = borrow, .nodes = nodes, .header = .{ .binding = source.binding, .filter_digest = source.filter, .seed = seed, .node_count = @intCast(nodes.len), .entry = entry, .max_level = maximum }, .encoder_capacity = quote.encoder_capacity, .admitted_peak = quote.total, .other_retained_bytes = other_retained_bytes };
    var construction: Construction = .{ .graph = &graph, .scratch = scratch, .limits = limits, .work = work };
    for (1..nodes.len) |i| try construction.addNode(@intCast(i));
    // Counted exact encoder temporary proves complete qualified codec invariants.
    const bytes = try a.alloc(u8, quote.encoder_capacity);
    defer a.free(bytes);
    _ = try graph.encode(bytes);
    return graph;
}
/// Accepted generation. Epoch is stored only after the new pair is linked.
/// The budget is one live generation plus the replacement, not admitted_peak.
/// Record blocks are id || coordinate bytes || revision || two flag bytes.
/// Pointer tables are count*8 of [*]u8. Freeing them also needs a count*4 length
/// table, and each journal row needs a 3xu32 meta record. Those extra requested
/// lengths are inside the budget. A fat slice would be count*16, so it is not used.
const JournalMeta = struct { op_len: u32, id_len: u32, block_len: u32 };
pub const Granted = struct { id: []const u8, revision: u64, coordinates: []const f32, query_allowed: bool, construction_allowed: bool };
pub const Op = struct { op_id: []const u8, kind: []const u8, id: []const u8, revision: u64, coordinates: []const f32 = &.{} };
pub const ApplyResponse = enum { accepted, duplicate_noop };
pub const ApplyEffect = enum { none, insert, update, delete };
pub const ApplyResult = struct { response: ApplyResponse, effect: ApplyEffect, store_generation: u64 };
pub const RebuildResponse = enum { fenced, failed };
pub const RebuildResult = struct { response: RebuildResponse, accepted_generation: ?u64, epoch: u64, store_generation: u64, failure_count: u64 };
fn add64(a: u64, b: u64) Error!u64 {
    return std.math.add(u64, a, b) catch error.Overflow;
}
fn kindCode(kind: []const u8) ?u8 {
    if (std.mem.eql(u8, kind, "insert")) return 0;
    if (std.mem.eql(u8, kind, "update")) return 1;
    if (std.mem.eql(u8, kind, "delete")) return 2;
    return null;
}
fn recordBytes(id_len: usize, dim: usize) Error!usize {
    return add(try add(id_len, try mul(dim, 4)), 10);
}
fn journalBytes(op_len: usize, id_len: usize, coord_bytes: usize) Error!usize {
    return add(try add(try add(op_len, id_len), 9), coord_bytes);
}
fn widthBytes(count: usize, width: usize) Error!usize {
    if (count == 0 or width == 0) return 0;
    return mul(count, width);
}
pub const Generation = struct {
    allocator: std.mem.Allocator,
    source: ?*s.Snapshot = null,
    graph: ?*Graph = null,
    epoch: u64 = 0,
    last_distance_calls: u64 = 0,
    last_edge_inspections: u64 = 0,
    store_generation: u64 = 0,
    accepted_generation: ?u64 = null,
    fence: bool = false,
    failure_count: u64 = 0,
    dimension: u16 = 0,
    record_ptr: [][*]u8 = &.{},
    record_len: []u32 = &.{},
    journal_ptr: [][*]u8 = &.{},
    journal_meta: []JournalMeta = &.{},
    fn rebuildResult(self: *const Generation, response: RebuildResponse) RebuildResult {
        return .{ .response = response, .accepted_generation = self.accepted_generation, .epoch = self.epoch, .store_generation = self.store_generation, .failure_count = self.failure_count };
    }
    fn liveGeneration(self: *const Generation) Error!usize {
        var sum: usize = 0;
        if (self.source) |src| {
            sum = try add(sum, @sizeOf(s.Snapshot));
            sum = try add(sum, try mul(src.coordinates.len, @sizeOf(f32)));
            sum = try add(sum, src.ids.len);
            sum = try add(sum, try mul(src.offsets.len, @sizeOf(u32)));
            sum = try add(sum, try mul(src.revisions.len, @sizeOf(u64)));
            sum = try add(sum, src.query_allowed.len);
        }
        if (self.graph) |g| {
            sum = try add(sum, @sizeOf(Graph));
            sum = try add(sum, try mul(g.nodes.len, @sizeOf(c.Node)));
        }
        return sum;
    }
    fn retainedLogs(self: *const Generation) Error!usize {
        var sum: usize = 0;
        for (self.record_len) |len| sum = try add(sum, @as(usize, len));
        for (self.journal_meta) |meta| sum = try add(sum, @as(usize, meta.block_len));
        sum = try add(sum, try widthBytes(self.record_ptr.len, @sizeOf([*]u8)));
        sum = try add(sum, try widthBytes(self.record_len.len, @sizeOf(u32)));
        sum = try add(sum, try widthBytes(self.journal_ptr.len, @sizeOf([*]u8)));
        sum = try add(sum, try widthBytes(self.journal_meta.len, @sizeOf(JournalMeta)));
        return sum;
    }
    fn publishWindow(self: *const Generation, n: usize, dim: usize, id_bytes: usize, grant: usize, caller: usize) Error!usize {
        const coords = try mul(try mul(n, dim), 4);
        const offsets = try mul(try add(n, 1), 4);
        const revisions = try mul(n, 8);
        var snapshot_blocks = try add(@sizeOf(s.Snapshot), coords);
        snapshot_blocks = try add(snapshot_blocks, id_bytes);
        snapshot_blocks = try add(snapshot_blocks, offsets);
        snapshot_blocks = try add(snapshot_blocks, revisions);
        snapshot_blocks = try add(snapshot_blocks, grant);
        const graph_blocks = try add(@sizeOf(Graph), try mul(n, @sizeOf(c.Node)));
        const steady = try add(snapshot_blocks, graph_blocks);
        const build_heap = try add(try add(steady, @sizeOf(Scratch)), try c.encodedLen(n));
        const create_heap = try add(snapshot_blocks, try mul(n, 2));
        const replacement = if (create_heap > build_heap) create_heap else build_heap;
        var window = try add(replacement, caller);
        window = try add(window, try self.liveGeneration());
        return try add(window, try self.retainedLogs());
    }
    fn applyWindow(self: *const Generation, record_len: usize, journal_len: usize, new_records: usize, new_journal: usize) Error!usize {
        var sum = try add(try self.liveGeneration(), try self.retainedLogs());
        sum = try add(sum, record_len);
        sum = try add(sum, journal_len);
        sum = try add(sum, try widthBytes(new_records, 8));
        sum = try add(sum, try widthBytes(new_records, 4));
        sum = try add(sum, try widthBytes(new_journal, 8));
        sum = try add(sum, try widthBytes(new_journal, @sizeOf(JournalMeta)));
        sum = try add(sum, try widthBytes(self.record_ptr.len, 8));
        sum = try add(sum, try widthBytes(self.journal_ptr.len, 8));
        return sum;
    }
    fn findRecord(self: *const Generation, id: []const u8) ?usize {
        const tail = @as(usize, self.dimension) * 4 + 10;
        for (self.record_len, 0..) |len, i| {
            if (@as(usize, len) < tail) continue;
            const id_len = @as(usize, len) - tail;
            if (id_len == id.len and std.mem.eql(u8, self.record_ptr[i][0..id_len], id)) return i;
        }
        return null;
    }
    fn recordRevision(self: *const Generation, index: usize) u64 {
        const len = @as(usize, self.record_len[index]);
        return std.mem.readInt(u64, self.record_ptr[index][len - 10 ..][0..8], .little);
    }
    fn recordBit(self: *const Generation, index: usize, construction: bool) bool {
        const len = @as(usize, self.record_len[index]);
        return self.record_ptr[index][if (construction) len - 2 else len - 1] == 1;
    }
    fn journalSame(ptr: [*]u8, meta: JournalMeta, op: Op, kind: u8) bool {
        const op_len = @as(usize, meta.op_len);
        const id_len = @as(usize, meta.id_len);
        const block_len = @as(usize, meta.block_len);
        if (id_len != op.id.len) return false;
        const mark = op_len + id_len;
        if (ptr[mark] != kind or !std.mem.eql(u8, ptr[op_len..][0..id_len], op.id)) return false;
        const revision = std.mem.readInt(u64, ptr[mark + 1 ..][0..8], .little);
        if (revision != op.revision) return false;
        const coords = ptr[mark + 9 .. block_len];
        return coords.len == op.coordinates.len * @sizeOf(f32) and std.mem.eql(u8, coords, std.mem.sliceAsBytes(op.coordinates));
    }
    fn freeOwned(self: *Generation) void {
        for (self.record_ptr, self.record_len) |ptr, len| if (len != 0) self.allocator.free(ptr[0..@as(usize, len)]);
        for (self.journal_ptr, self.journal_meta) |ptr, meta| if (meta.block_len != 0) self.allocator.free(ptr[0..@as(usize, meta.block_len)]);
        if (self.record_ptr.len != 0) self.allocator.free(self.record_ptr);
        if (self.record_len.len != 0) self.allocator.free(self.record_len);
        if (self.journal_ptr.len != 0) self.allocator.free(self.journal_ptr);
        if (self.journal_meta.len != 0) self.allocator.free(self.journal_meta);
        self.record_ptr = &.{};
        self.record_len = &.{};
        self.journal_ptr = &.{};
        self.journal_meta = &.{};
    }
    pub fn deinit(self: *Generation) void {
        if (self.graph) |g| {
            g.deinit();
            self.allocator.destroy(g);
            self.graph = null;
        }
        if (self.source) |src| {
            src.close() catch unreachable;
            self.allocator.destroy(src);
            self.source = null;
        }
        self.freeOwned();
    }
    fn install(self: *Generation, binding: v.Binding, filter: [32]u8, candidates: []const v.Candidate, flags: ?[]const bool, seed: u64, limits: Limits, caller: usize) Error!void {
        if (seed == 0 or candidates.len == 0 or candidates.len > 4096) return error.InvalidInput;
        if (limits.total_peak_limit > s.peak_max or limits.distance_calls > 35545088 or limits.edge_inspections > 35545088) return error.InvalidLimits;
        if (flags) |row| if (row.len != candidates.len) return error.InvalidInput;
        _ = c.encodeHeader(.{ .binding = binding, .filter_digest = filter, .seed = seed, .node_count = 1, .entry = 0, .max_level = 0 }) catch return error.InvalidBinding;
        if (binding.metric == .cosine) {
            for (candidates) |cand| {
                var nonzero = false;
                for (cand.coordinates) |x| nonzero = nonzero or x != 0;
                if (!nonzero) return error.ZeroNorm;
            }
        }
        _ = try s.quote(candidates, binding.dimension, caller);
        const next_epoch = try add64(self.epoch, 1);
        var id_bytes: usize = 0;
        for (candidates) |cand| id_bytes = try add(id_bytes, cand.id.len);
        const grant: usize = if (flags) |row| row.len else 0;
        const window = try self.publishWindow(candidates.len, binding.dimension, id_bytes, grant, caller);
        if (window > limits.total_peak_limit) return error.BudgetExceeded;
        const src = try self.allocator.create(s.Snapshot);
        errdefer self.allocator.destroy(src);
        src.* = try s.create(self.allocator, binding, filter, candidates, caller, .{ .total_peak_limit = limits.total_peak_limit });
        errdefer src.close() catch unreachable;
        if (flags) |row| {
            const bools = try self.allocator.alloc(bool, candidates.len);
            errdefer if (src.query_allowed.len == 0) self.allocator.free(bools);
            for (0..candidates.len) |i| {
                const id = src.ids[src.offsets[i]..src.offsets[i + 1]];
                var matched = false;
                for (candidates, 0..) |cand, k| {
                    if (std.mem.eql(u8, cand.id, id)) {
                        bools[i] = row[k];
                        matched = true;
                        break;
                    }
                }
                if (!matched) return error.InvalidBinding;
            }
            src.query_allowed = bools;
        }
        const slot = try self.allocator.create(Graph);
        errdefer self.allocator.destroy(slot);
        var built: Work = .{};
        var inner = limits;
        inner.total_peak_limit = s.peak_max;
        slot.* = try build(self.allocator, src, seed, inner, 0, &built);
        errdefer slot.deinit();
        const old_graph = self.graph;
        const old_source = self.source;
        if (flags != null) src.protected = true;
        self.graph = slot;
        self.source = src;
        if (old_graph) |old| {
            old.deinit();
            self.allocator.destroy(old);
        }
        if (old_source) |old| {
            old.close() catch unreachable;
            self.allocator.destroy(old);
        }
        self.epoch = next_epoch;
        self.last_distance_calls = built.distance_calls;
        self.last_edge_inspections = built.edge_inspections;
        self.fence = false;
        self.accepted_generation = null;
    }
    pub fn publish(self: *Generation, binding: v.Binding, filter: [32]u8, candidates: []const v.Candidate, seed: u64, limits: Limits, caller: usize) Error!void {
        try self.install(binding, filter, candidates, null, seed, limits, caller);
    }
    pub fn publishGranted(self: *Generation, binding: v.Binding, filter: [32]u8, rows: []const Granted, seed: u64, limits: Limits, caller: usize) Error!void {
        if (seed == 0) return error.InvalidInput;
        if (limits.total_peak_limit > s.peak_max or limits.distance_calls > 35545088 or limits.edge_inspections > 35545088) return error.InvalidLimits;
        _ = c.encodeHeader(.{ .binding = binding, .filter_digest = filter, .seed = seed, .node_count = 1, .entry = 0, .max_level = 0 }) catch return error.InvalidBinding;
        var n: usize = 0;
        var id_bytes: usize = 0;
        for (rows, 0..) |row, i| {
            if (row.id.len == 0 or row.id.len > 160 or row.revision == 0 or !std.unicode.utf8ValidateSlice(row.id)) return error.InvalidCandidate;
            for (rows[0..i]) |prior| if (std.mem.eql(u8, prior.id, row.id)) return error.InvalidCandidate;
            if (!row.construction_allowed) continue;
            n += 1;
            id_bytes = try add(id_bytes, row.id.len);
        }
        if (n == 0 or n > 4096) return error.InvalidInput;
        const shell = try mul(n, @sizeOf(v.Candidate));
        const counted = try add(caller, shell);
        const window = try self.publishWindow(n, binding.dimension, id_bytes, n, counted);
        if (window > limits.total_peak_limit) return error.BudgetExceeded;
        const kept = try self.allocator.alloc(v.Candidate, n);
        defer self.allocator.free(kept);
        var flag_row: [4096]bool = undefined;
        var w: usize = 0;
        for (rows) |row| {
            if (!row.construction_allowed) continue;
            kept[w] = .{ .id = row.id, .revision = row.revision, .coordinates = row.coordinates };
            flag_row[w] = row.query_allowed;
            w += 1;
        }
        try self.install(binding, filter, kept, flag_row[0..n], seed, limits, counted);
    }
    pub fn restart(self: *Generation, limits: Limits) Error!void {
        const g = self.graph orelse return error.Closed;
        const src = self.source orelse return error.Closed;
        if (limits.total_peak_limit > s.peak_max or limits.distance_calls > 35545088 or limits.edge_inspections > 35545088) return error.InvalidLimits;
        const n = g.nodes.len;
        const dim = g.header.binding.dimension;
        if (src.protected and src.query_allowed.len != n) return error.InvalidBinding;
        const caller = try add(try add(src.ids.len, try mul(try mul(n, dim), 4)), try mul(n, @sizeOf(v.Candidate)));
        const grant: usize = if (src.protected) n else 0;
        const window = try self.publishWindow(n, dim, src.ids.len, grant, caller);
        if (window > limits.total_peak_limit) return error.BudgetExceeded;
        const coords = try self.allocator.alloc(f32, try mul(n, dim));
        defer self.allocator.free(coords);
        const ids = try self.allocator.alloc(u8, src.ids.len);
        defer self.allocator.free(ids);
        @memcpy(ids, src.ids);
        const cands = try self.allocator.alloc(v.Candidate, n);
        defer self.allocator.free(cands);
        for (0..n) |i| {
            const out = coords[i * dim ..][0..dim];
            @memcpy(out, src.coordinates[i * dim ..][0..dim]);
            const id = ids[src.offsets[i]..src.offsets[i + 1]];
            if (!std.mem.eql(u8, id, g.nodes[i].id) or g.nodes[i].revision != src.revisions[i]) return error.InvalidBinding;
            cands[i] = .{ .id = id, .revision = src.revisions[i], .coordinates = out };
        }
        if (src.protected) {
            try self.install(g.header.binding, g.header.filter_digest, cands, src.query_allowed, g.header.seed, limits, caller);
        } else try self.install(g.header.binding, g.header.filter_digest, cands, null, g.header.seed, limits, caller);
    }
    pub fn apply(self: *Generation, op: Op) Error!ApplyResult {
        if (op.op_id.len == 0 or op.op_id.len > 160 or !std.unicode.utf8ValidateSlice(op.op_id)) return error.InvalidCandidate;
        const coded = kindCode(op.kind);
        for (self.journal_ptr, self.journal_meta) |ptr, meta| {
            if (@as(usize, meta.op_len) != op.op_id.len or !std.mem.eql(u8, ptr[0..@as(usize, meta.op_len)], op.op_id)) continue;
            if (coded) |kind| {
                if (Generation.journalSame(ptr, meta, op, kind)) return .{ .response = .duplicate_noop, .effect = .none, .store_generation = self.store_generation };
            }
            return error.Conflict;
        }
        const kind = coded orelse return error.InvalidCandidate;
        if (op.id.len == 0 or op.id.len > 160 or op.revision == 0 or !std.unicode.utf8ValidateSlice(op.id)) return error.InvalidCandidate;
        if (kind == 2) {
            if (op.coordinates.len != 0) return error.InvalidCandidate;
        } else {
            if (op.coordinates.len == 0 or op.coordinates.len > 256) return error.InvalidInput;
            for (op.coordinates) |x| if (!std.math.isFinite(x)) return error.InvalidInput;
            if (self.dimension != 0 and op.coordinates.len != @as(usize, self.dimension)) return error.InvalidCandidate;
        }
        const existing = self.findRecord(op.id);
        var effect: ApplyEffect = undefined;
        var flags_c = true;
        var flags_q = true;
        var dim = self.dimension;
        const slot = existing orelse 0;
        if (kind == 0) {
            if (existing != null or op.revision != 1) return error.Conflict;
            if (self.record_ptr.len == 4096) return error.InvalidInput;
            if (dim == 0) dim = @intCast(op.coordinates.len);
            effect = .insert;
        } else if (kind == 1) {
            if (existing == null) return error.Conflict;
            if (op.revision != try add64(self.recordRevision(slot), 1)) return error.Conflict;
            flags_c = self.recordBit(slot, true);
            flags_q = self.recordBit(slot, false);
            effect = .update;
        } else {
            if (existing == null) return error.Conflict;
            if (op.revision != try add64(self.recordRevision(slot), 1)) return error.Conflict;
            effect = .delete;
        }
        const next_gen = try add64(self.store_generation, 1);
        const coord_bytes: usize = if (effect == .delete) 0 else @as(usize, dim) * 4;
        const record_len: usize = if (effect == .delete) 0 else try recordBytes(op.id.len, @as(usize, dim));
        const journal_len = try journalBytes(op.op_id.len, op.id.len, coord_bytes);
        const new_records = if (effect == .insert) self.record_ptr.len + 1 else if (effect == .delete) self.record_ptr.len - 1 else self.record_ptr.len;
        const new_journal = self.journal_ptr.len + 1;
        const window = try self.applyWindow(record_len, journal_len, new_records, new_journal);
        if (window > s.peak_max) return error.BudgetExceeded;
        var record: ?[]u8 = null;
        errdefer if (record) |bytes| self.allocator.free(bytes);
        if (effect != .delete) {
            const bytes = try self.allocator.alloc(u8, record_len);
            record = bytes;
            @memcpy(bytes[0..op.id.len], op.id);
            @memcpy(bytes[op.id.len..][0..coord_bytes], std.mem.sliceAsBytes(op.coordinates));
            std.mem.writeInt(u64, bytes[op.id.len + coord_bytes ..][0..8], op.revision, .little);
            bytes[bytes.len - 2] = if (flags_c) 1 else 0;
            bytes[bytes.len - 1] = if (flags_q) 1 else 0;
        }
        const journal = try self.allocator.alloc(u8, journal_len);
        errdefer self.allocator.free(journal);
        @memcpy(journal[0..op.op_id.len], op.op_id);
        @memcpy(journal[op.op_id.len..][0..op.id.len], op.id);
        journal[op.op_id.len + op.id.len] = kind;
        std.mem.writeInt(u64, journal[op.op_id.len + op.id.len + 1 ..][0..8], op.revision, .little);
        if (coord_bytes != 0) @memcpy(journal[op.op_id.len + op.id.len + 9 ..][0..coord_bytes], std.mem.sliceAsBytes(op.coordinates));
        var rptr: [][*]u8 = &.{};
        errdefer if (rptr.len != 0) self.allocator.free(rptr);
        var rlen: []u32 = &.{};
        errdefer if (rlen.len != 0) self.allocator.free(rlen);
        var jptr: [][*]u8 = &.{};
        errdefer if (jptr.len != 0) self.allocator.free(jptr);
        var jmeta: []JournalMeta = &.{};
        errdefer if (jmeta.len != 0) self.allocator.free(jmeta);
        if (new_records != 0) {
            rptr = try self.allocator.alloc([*]u8, new_records);
            rlen = try self.allocator.alloc(u32, new_records);
        }
        jptr = try self.allocator.alloc([*]u8, new_journal);
        jmeta = try self.allocator.alloc(JournalMeta, new_journal);
        var at: usize = 0;
        for (self.record_ptr, 0..) |ptr, i| {
            if (effect != .insert and i == slot and effect == .delete) continue;
            if (effect == .update and i == slot) {
                rptr[at] = record.?.ptr;
                rlen[at] = @intCast(record_len);
            } else {
                rptr[at] = ptr;
                rlen[at] = self.record_len[i];
            }
            at += 1;
        }
        if (effect == .insert) {
            rptr[at] = record.?.ptr;
            rlen[at] = @intCast(record_len);
        }
        for (self.journal_ptr, 0..) |ptr, i| {
            jptr[i] = ptr;
            jmeta[i] = self.journal_meta[i];
        }
        jptr[self.journal_ptr.len] = journal.ptr;
        jmeta[self.journal_ptr.len] = .{ .op_len = @intCast(op.op_id.len), .id_len = @intCast(op.id.len), .block_len = @intCast(journal_len) };
        const old_rptr = self.record_ptr;
        const old_rlen = self.record_len;
        const old_jptr = self.journal_ptr;
        const old_jmeta = self.journal_meta;
        const discarded: ?[]u8 = if (effect == .insert) null else self.record_ptr[slot][0..@as(usize, self.record_len[slot])];
        self.record_ptr = rptr;
        self.record_len = rlen;
        self.journal_ptr = jptr;
        self.journal_meta = jmeta;
        if (old_rptr.len != 0) self.allocator.free(old_rptr);
        if (old_rlen.len != 0) self.allocator.free(old_rlen);
        if (old_jptr.len != 0) self.allocator.free(old_jptr);
        if (old_jmeta.len != 0) self.allocator.free(old_jmeta);
        if (discarded) |bytes| self.allocator.free(bytes);
        self.dimension = dim;
        self.store_generation = next_gen;
        return .{ .response = .accepted, .effect = effect, .store_generation = self.store_generation };
    }
    pub fn rebuild(self: *Generation, binding: v.Binding, filter: [32]u8, seed: u64, fail: bool) Error!RebuildResult {
        if (fail) {
            self.failure_count = try add64(self.failure_count, 1);
            return self.rebuildResult(.failed);
        }
        if (seed == 0 or self.record_ptr.len == 0 or self.dimension == 0) return error.InvalidInput;
        if (binding.dimension != @as(usize, self.dimension)) return error.InvalidBinding;
        var n: usize = 0;
        var id_bytes: usize = 0;
        for (0..self.record_ptr.len) |i| {
            if (!self.recordBit(i, true)) continue;
            n += 1;
            id_bytes = try add(id_bytes, @as(usize, self.record_len[i]) - (@as(usize, self.dimension) * 4 + 10));
        }
        if (n == 0 or n > 4096) return error.InvalidInput;
        const caller = try add(try add(id_bytes, try mul(try mul(n, @as(usize, self.dimension)), 4)), try mul(n, @sizeOf(v.Candidate)));
        const window = try self.publishWindow(n, @as(usize, self.dimension), id_bytes, n, caller);
        if (window > s.peak_max) return error.BudgetExceeded;
        const coords = try self.allocator.alloc(f32, try mul(n, @as(usize, self.dimension)));
        defer self.allocator.free(coords);
        const ids = try self.allocator.alloc(u8, id_bytes);
        defer self.allocator.free(ids);
        const cands = try self.allocator.alloc(v.Candidate, n);
        defer self.allocator.free(cands);
        var flag_row: [4096]bool = undefined;
        var w: usize = 0;
        var id_at: usize = 0;
        const dim = @as(usize, self.dimension);
        for (0..self.record_ptr.len) |i| {
            if (!self.recordBit(i, true)) continue;
            const len = @as(usize, self.record_len[i]);
            const tail = dim * 4 + 10;
            const id_len = len - tail;
            @memcpy(ids[id_at..][0..id_len], self.record_ptr[i][0..id_len]);
            const out = coords[w * dim ..][0..dim];
            @memcpy(std.mem.sliceAsBytes(out), self.record_ptr[i][id_len..][0 .. dim * 4]);
            cands[w] = .{ .id = ids[id_at..][0..id_len], .revision = self.recordRevision(i), .coordinates = out };
            flag_row[w] = self.recordBit(i, false);
            id_at += id_len;
            w += 1;
        }
        try self.install(binding, filter, cands, flag_row[0..n], seed, .{ .total_peak_limit = s.peak_max }, caller);
        self.accepted_generation = self.store_generation;
        self.fence = true;
        return self.rebuildResult(.fenced);
    }
};
