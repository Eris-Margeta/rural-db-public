//! Isolated compact-graph experiment helpers.
//! Part 1: independent edge-set BFS oracle.
//! Part 2: immutable dense-ID CSR plus bounded sorted deltas (no live service route).
//! Production routes stay on `graph/relations.zig` verified adjacency.
const std = @import("std");

pub const Edge = struct {
    id: []const u8,
    from: []const u8,
    to: []const u8,
    kind: []const u8 = "link",
};

pub const Limits = struct {
    max_hops: usize = 16,
    max_nodes: usize = 10_000,
    max_edges: usize = 10_000,
};

/// Expansion prune skips non-matching edges during BFS; output filter omits non-matching
/// reached nodes from the result while still expanding through them (start always kept).
pub const Filter = struct {
    expand_kind: ?[]const u8 = null,
    output_kind_of_inbound: ?[]const u8 = null,
};

pub const Error = error{
    InvalidRelation,
    InvalidDelta,
    GenerationConflict,
    UnknownGeneration,
    LimitExceeded,
    OutOfMemory,
    RelationExists,
};

fn validId(value: []const u8) Error!void {
    if (value.len == 0 or value.len > 160) return error.InvalidRelation;
}

/// The identity rules of `graph/relations.zig` for the common valid domain.
pub fn validateEdge(edge: Edge) Error!void {
    try validId(edge.id);
    try validId(edge.from);
    try validId(edge.to);
    try validId(edge.kind);
    if (std.mem.eql(u8, edge.from, edge.to)) return error.InvalidRelation;
}

/// Base input must have unique edge IDs already sorted in ascending byte order.
pub fn validateBase(edges: []const Edge) Error!void {
    for (edges, 0..) |edge, index| {
        try validateEdge(edge);
        if (index == 0) continue;
        const previous = edges[index - 1];
        switch (std.mem.order(u8, previous.id, edge.id)) {
            .lt => {},
            .eq => return error.InvalidRelation,
            .gt => return error.InvalidRelation,
        }
    }
}

fn lessOutgoing(a: Edge, b: Edge) bool {
    const from_order = std.mem.order(u8, a.from, b.from);
    if (from_order != .eq) return from_order == .lt;
    return std.mem.order(u8, a.id, b.id) == .lt;
}

fn firstOutgoing(sorted: []const Edge, from: []const u8) ?usize {
    var lo: usize = 0;
    var hi: usize = sorted.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (std.mem.order(u8, sorted[mid].from, from) == .lt) lo = mid + 1 else hi = mid;
    }
    if (lo < sorted.len and std.mem.eql(u8, sorted[lo].from, from)) return lo;
    return null;
}

/// Independent FIFO BFS: start included, first enqueue wins, outgoing by from then edge id.
/// Caller owns returned node id slices (duplicates of input bytes) and must free them.
pub fn bfs(allocator: std.mem.Allocator, edges: []const Edge, start: []const u8, limits: Limits) Error![]const []const u8 {
    return bfsFiltered(allocator, edges, start, limits, .{});
}

pub fn bfsFiltered(allocator: std.mem.Allocator, edges: []const Edge, start: []const u8, limits: Limits, filter: Filter) Error![]const []const u8 {
    try validId(start);
    try validateBase(edges);
    if (limits.max_nodes == 0) return error.LimitExceeded;

    const sorted = try allocator.alloc(Edge, edges.len);
    defer allocator.free(sorted);
    @memcpy(sorted, edges);
    std.mem.sort(Edge, sorted, {}, struct {
        fn less(_: void, a: Edge, b: Edge) bool {
            return lessOutgoing(a, b);
        }
    }.less);

    var output = std.array_list.Managed([]const u8).init(allocator);
    errdefer {
        for (output.items) |id| allocator.free(id);
        output.deinit();
    }
    var queue = std.array_list.Managed(struct { id: []const u8, depth: usize, via_kind: []const u8 }).init(allocator);
    defer queue.deinit();
    var seen = std.StringHashMap(void).init(allocator);
    defer seen.deinit();

    try queue.append(.{ .id = start, .depth = 0, .via_kind = "" });
    try seen.put(start, {});
    var head: usize = 0;
    var traversed_edges: usize = 0;
    while (head < queue.items.len) : (head += 1) {
        const item = queue.items[head];
        const include = item.depth == 0 or filter.output_kind_of_inbound == null or std.mem.eql(u8, filter.output_kind_of_inbound.?, item.via_kind);
        if (include) {
            if (output.items.len == limits.max_nodes) return error.LimitExceeded;
            const owned = try allocator.dupe(u8, item.id);
            errdefer allocator.free(owned);
            try output.append(owned);
        }
        if (item.depth == limits.max_hops) continue;
        const first = firstOutgoing(sorted, item.id) orelse continue;
        for (sorted[first..]) |edge| {
            if (!std.mem.eql(u8, edge.from, item.id)) break;
            if (filter.expand_kind) |want| {
                if (!std.mem.eql(u8, edge.kind, want)) continue;
            }
            traversed_edges += 1;
            if (traversed_edges > limits.max_edges) return error.LimitExceeded;
            if (!seen.contains(edge.to)) {
                if (seen.count() == limits.max_nodes) return error.LimitExceeded;
                try queue.append(.{ .id = edge.to, .depth = item.depth + 1, .via_kind = edge.kind });
                try seen.put(edge.to, {});
            }
        }
    }
    return try output.toOwnedSlice();
}

pub fn freeNodes(allocator: std.mem.Allocator, nodes: []const []const u8) void {
    for (nodes) |id| allocator.free(id);
    allocator.free(nodes);
}

pub const DeltaOpKind = enum { insert, delete };

pub const DeltaOp = struct {
    kind: DeltaOpKind,
    edge: Edge,
};

/// Deltas must name an exact parent generation and be sorted by unique edge id.
pub const Delta = struct {
    parent_generation: u64,
    ops: []const DeltaOp,
};

pub fn validateDeltaOps(ops: []const DeltaOp) Error!void {
    for (ops, 0..) |op, index| {
        try validateEdge(op.edge);
        if (index == 0) continue;
        const previous = ops[index - 1];
        switch (std.mem.order(u8, previous.edge.id, op.edge.id)) {
            .lt => {},
            .eq => return error.InvalidDelta,
            .gt => return error.InvalidDelta,
        }
    }
}

const Csr = struct {
    allocator: std.mem.Allocator,
    generation: u64,
    node_ids: []const []const u8,
    offsets: []const usize,
    to_dense: []const u32,
    edge_ids: []const []const u8,
    edge_kinds: []const []const u8,
    edge_count: usize,

    fn deinit(self: *Csr) void {
        for (self.node_ids) |id| self.allocator.free(id);
        self.allocator.free(self.node_ids);
        self.allocator.free(self.offsets);
        self.allocator.free(self.to_dense);
        for (self.edge_ids) |id| self.allocator.free(id);
        self.allocator.free(self.edge_ids);
        for (self.edge_kinds) |kind| self.allocator.free(kind);
        self.allocator.free(self.edge_kinds);
        self.* = undefined;
    }

    fn materializeEdges(self: *const Csr, allocator: std.mem.Allocator) Error![]Edge {
        const edges = try allocator.alloc(Edge, self.edge_count);
        errdefer allocator.free(edges);
        var written: usize = 0;
        for (self.node_ids, 0..) |from, from_dense| {
            const begin = self.offsets[from_dense];
            const end = self.offsets[from_dense + 1];
            for (begin..end) |index| {
                edges[written] = .{
                    .id = self.edge_ids[index],
                    .from = from,
                    .to = self.node_ids[self.to_dense[index]],
                    .kind = self.edge_kinds[index],
                };
                written += 1;
            }
        }
        std.mem.sort(Edge, edges, {}, struct {
            fn less(_: void, a: Edge, b: Edge) bool {
                return std.mem.order(u8, a.id, b.id) == .lt;
            }
        }.less);
        return edges;
    }

    fn traverse(self: *const Csr, allocator: std.mem.Allocator, start: []const u8, limits: Limits, filter: Filter) Error![]const []const u8 {
        try validId(start);
        if (limits.max_nodes == 0) return error.LimitExceeded;
        const start_dense = findNode(self.node_ids, start) orelse {
            const owned = try allocator.dupe(u8, start);
            errdefer allocator.free(owned);
            const only = try allocator.alloc([]const u8, 1);
            only[0] = owned;
            return only;
        };

        var output = std.array_list.Managed([]const u8).init(allocator);
        errdefer {
            for (output.items) |id| allocator.free(id);
            output.deinit();
        }
        var queue = std.array_list.Managed(struct { dense: u32, depth: usize, via_kind: []const u8 }).init(allocator);
        defer queue.deinit();
        var seen = try allocator.alloc(bool, self.node_ids.len);
        defer allocator.free(seen);
        @memset(seen, false);

        try queue.append(.{ .dense = start_dense, .depth = 0, .via_kind = "" });
        seen[start_dense] = true;
        var head: usize = 0;
        var traversed_edges: usize = 0;
        var seen_count: usize = 1;
        while (head < queue.items.len) : (head += 1) {
            const item = queue.items[head];
            const include = item.depth == 0 or filter.output_kind_of_inbound == null or std.mem.eql(u8, filter.output_kind_of_inbound.?, item.via_kind);
            if (include) {
                if (output.items.len == limits.max_nodes) return error.LimitExceeded;
                const owned = try allocator.dupe(u8, self.node_ids[item.dense]);
                errdefer allocator.free(owned);
                try output.append(owned);
            }
            if (item.depth == limits.max_hops) continue;
            const begin = self.offsets[item.dense];
            const end = self.offsets[item.dense + 1];
            for (begin..end) |index| {
                if (filter.expand_kind) |want| {
                    if (!std.mem.eql(u8, self.edge_kinds[index], want)) continue;
                }
                traversed_edges += 1;
                if (traversed_edges > limits.max_edges) return error.LimitExceeded;
                const to = self.to_dense[index];
                if (!seen[to]) {
                    if (seen_count == limits.max_nodes) return error.LimitExceeded;
                    seen[to] = true;
                    seen_count += 1;
                    try queue.append(.{ .dense = to, .depth = item.depth + 1, .via_kind = self.edge_kinds[index] });
                }
            }
        }
        return try output.toOwnedSlice();
    }
};

fn findNode(node_ids: []const []const u8, id: []const u8) ?u32 {
    for (node_ids, 0..) |node, index| {
        if (std.mem.eql(u8, node, id)) return @intCast(index);
    }
    return null;
}

fn buildCsr(allocator: std.mem.Allocator, generation: u64, edges: []const Edge) Error!Csr {
    try validateBase(edges);
    var node_set = std.StringHashMap(void).init(allocator);
    defer node_set.deinit();
    for (edges) |edge| {
        try node_set.put(edge.from, {});
        try node_set.put(edge.to, {});
    }
    const node_count = node_set.count();
    const node_ids = try allocator.alloc([]const u8, node_count);
    errdefer {
        for (node_ids[0..]) |id| allocator.free(id);
        allocator.free(node_ids);
    }
    var node_index: usize = 0;
    var it = node_set.keyIterator();
    while (it.next()) |key| {
        node_ids[node_index] = try allocator.dupe(u8, key.*);
        node_index += 1;
    }
    std.mem.sort([]const u8, node_ids, {}, struct {
        fn less(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.less);

    const outgoing = try allocator.alloc(Edge, edges.len);
    defer allocator.free(outgoing);
    @memcpy(outgoing, edges);
    std.mem.sort(Edge, outgoing, {}, struct {
        fn less(_: void, a: Edge, b: Edge) bool {
            return lessOutgoing(a, b);
        }
    }.less);

    const offsets = try allocator.alloc(usize, node_count + 1);
    errdefer allocator.free(offsets);
    const to_dense = try allocator.alloc(u32, edges.len);
    errdefer allocator.free(to_dense);
    const edge_ids = try allocator.alloc([]const u8, edges.len);
    errdefer {
        for (edge_ids[0..]) |id| allocator.free(id);
        allocator.free(edge_ids);
    }
    const edge_kinds = try allocator.alloc([]const u8, edges.len);
    errdefer {
        for (edge_kinds[0..]) |kind| allocator.free(kind);
        allocator.free(edge_kinds);
    }

    var write: usize = 0;
    for (node_ids, 0..) |from, from_dense| {
        offsets[from_dense] = write;
        for (outgoing) |edge| {
            if (!std.mem.eql(u8, edge.from, from)) continue;
            const to = findNode(node_ids, edge.to) orelse return error.InvalidRelation;
            to_dense[write] = to;
            edge_ids[write] = try allocator.dupe(u8, edge.id);
            edge_kinds[write] = try allocator.dupe(u8, edge.kind);
            write += 1;
        }
    }
    offsets[node_count] = write;
    if (write != edges.len) return error.InvalidRelation;

    return .{
        .allocator = allocator,
        .generation = generation,
        .node_ids = node_ids,
        .offsets = offsets,
        .to_dense = to_dense,
        .edge_ids = edge_ids,
        .edge_kinds = edge_kinds,
        .edge_count = edges.len,
    };
}

/// Retained immutable generation pin. Caller must release; store may free on deinit only after release.
pub const Pin = struct {
    store: *CompactStore,
    generation: u64,

    pub fn release(self: *Pin) void {
        self.store.releasePin(self.generation);
        self.* = undefined;
    }

    pub fn traverse(self: *const Pin, allocator: std.mem.Allocator, start: []const u8, limits: Limits) Error![]const []const u8 {
        return self.traverseFiltered(allocator, start, limits, .{});
    }

    pub fn traverseFiltered(self: *const Pin, allocator: std.mem.Allocator, start: []const u8, limits: Limits, filter: Filter) Error![]const []const u8 {
        const csr = self.store.csrFor(self.generation) orelse return error.UnknownGeneration;
        return csr.traverse(allocator, start, limits, filter);
    }
};

const GenerationSlot = struct {
    csr: Csr,
    pin_count: usize = 0,
};

/// Experiment-only store: base CSR plus monotonic generations from sorted deltas.
pub const CompactStore = struct {
    allocator: std.mem.Allocator,
    generations: std.array_list.Managed(GenerationSlot),
    live_generation: u64,

    pub fn initBase(allocator: std.mem.Allocator, edges: []const Edge) Error!CompactStore {
        var store: CompactStore = .{
            .allocator = allocator,
            .generations = std.array_list.Managed(GenerationSlot).init(allocator),
            .live_generation = 0,
        };
        errdefer store.deinit();
        const csr = try buildCsr(allocator, 0, edges);
        try store.generations.append(.{ .csr = csr });
        return store;
    }

    pub fn deinit(self: *CompactStore) void {
        for (self.generations.items) |*slot| slot.csr.deinit();
        self.generations.deinit();
        self.* = undefined;
    }

    fn csrFor(self: *const CompactStore, generation: u64) ?*const Csr {
        for (self.generations.items) |*slot| {
            if (slot.csr.generation == generation) return &slot.csr;
        }
        return null;
    }

    fn slotFor(self: *CompactStore, generation: u64) ?*GenerationSlot {
        for (self.generations.items) |*slot| {
            if (slot.csr.generation == generation) return slot;
        }
        return null;
    }

    pub fn pin(self: *CompactStore, generation: u64) Error!Pin {
        const slot = self.slotFor(generation) orelse return error.UnknownGeneration;
        slot.pin_count += 1;
        return .{ .store = self, .generation = generation };
    }

    fn releasePin(self: *CompactStore, generation: u64) void {
        if (self.slotFor(generation)) |slot| {
            if (slot.pin_count > 0) slot.pin_count -= 1;
        }
    }

    pub fn applyDelta(self: *CompactStore, delta: Delta) Error!u64 {
        try validateDeltaOps(delta.ops);
        if (delta.parent_generation != self.live_generation) return error.GenerationConflict;
        const parent = self.csrFor(delta.parent_generation) orelse return error.UnknownGeneration;

        const edges = try parent.materializeEdges(self.allocator);
        defer self.allocator.free(edges);
        var live = std.StringHashMap(Edge).init(self.allocator);
        defer live.deinit();
        for (edges) |edge| try live.put(edge.id, edge);

        for (delta.ops) |op| {
            switch (op.kind) {
                .insert => {
                    if (live.contains(op.edge.id)) return error.RelationExists;
                    try live.put(op.edge.id, op.edge);
                },
                .delete => {
                    if (!live.contains(op.edge.id)) return error.InvalidDelta;
                    _ = live.remove(op.edge.id);
                },
            }
        }

        const next = try self.allocator.alloc(Edge, live.count());
        defer self.allocator.free(next);
        var index: usize = 0;
        var it = live.valueIterator();
        while (it.next()) |edge| {
            next[index] = edge.*;
            index += 1;
        }
        std.mem.sort(Edge, next, {}, struct {
            fn less(_: void, a: Edge, b: Edge) bool {
                return std.mem.order(u8, a.id, b.id) == .lt;
            }
        }.less);

        const new_generation = self.live_generation + 1;
        const csr = try buildCsr(self.allocator, new_generation, next);
        try self.generations.append(.{ .csr = csr });
        self.live_generation = new_generation;
        return new_generation;
    }

    /// Compaction publishes a replacement CSR for the live generation bytes; old pins stay.
    pub fn compactLive(self: *CompactStore) Error!void {
        const live = self.csrFor(self.live_generation) orelse return error.UnknownGeneration;
        const edges = try live.materializeEdges(self.allocator);
        defer self.allocator.free(edges);
        const replacement_generation = self.live_generation + 1;
        const csr = try buildCsr(self.allocator, replacement_generation, edges);
        try self.generations.append(.{ .csr = csr });
        self.live_generation = replacement_generation;
    }

    /// Fork a new live generation from a retained generation; parent pins stay unchanged.
    pub fn forkFrom(self: *CompactStore, generation: u64) Error!u64 {
        const parent = self.csrFor(generation) orelse return error.UnknownGeneration;
        const edges = try parent.materializeEdges(self.allocator);
        defer self.allocator.free(edges);
        const new_generation = self.live_generation + 1;
        const csr = try buildCsr(self.allocator, new_generation, edges);
        try self.generations.append(.{ .csr = csr });
        self.live_generation = new_generation;
        return new_generation;
    }
};

test "validId rejects empty and overlong ids" {
    const testing = std.testing;

    try testing.expectError(error.InvalidRelation, validId(""));

    var overlong: [161]u8 = undefined;
    @memset(&overlong, 'x');
    try testing.expectError(error.InvalidRelation, validId(overlong[0..]));

    var at_limit: [160]u8 = undefined;
    @memset(&at_limit, 'a');
    try validId(at_limit[0..]);
    try validId("a");
}
