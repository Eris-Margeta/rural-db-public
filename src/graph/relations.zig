//! Typed relation records and cycle-safe traversal over one immutable branch snapshot.
const std = @import("std");
const read = @import("../engine/read_view.zig");
const state = @import("../engine/state.zig");
const document = @import("../model/document.zig");

pub const namespace = "relation/";
pub const forward_namespace = "relation-forward/";
pub const reverse_namespace = "relation-reverse/";
pub const versioned_forward_namespace = "relation-v2/f/";
pub const versioned_reverse_namespace = "relation-v2/r/";
const max_audit_relation_bytes = 128 * 1024;
pub const Edge = struct { id: []const u8, from: []const u8, to: []const u8, kind: []const u8, properties_json: []const u8 = "{}" };
pub const Limits = struct { max_hops: usize = 16, max_nodes: usize = 10_000, max_edges: usize = 10_000 };
pub const Error = error{ InvalidRelation, InvalidRelationRecord, EndpointMissing, EndpointDeleted, RelationExists, IncidentEdges, LimitExceeded };

/// Owned engine mutations for one atomic relation operation. The service sets
/// the branch/head/request identity and submits this slice as a single batch.
pub const Lowered = struct {
    allocator: std.mem.Allocator,
    mutations: []state.Mutation,
    pub fn deinit(self: *Lowered) void {
        for (self.mutations) |mutation| switch (mutation) {
            .create, .put => |entry| {
                self.allocator.free(@constCast(entry.key));
                self.allocator.free(@constCast(entry.value));
            },
            .delete => |deleted_key| self.allocator.free(@constCast(deleted_key)),
        };
        self.allocator.free(self.mutations);
    }
};

pub fn key(allocator: std.mem.Allocator, id: []const u8) ![]u8 {
    try validId(id);
    return std.fmt.allocPrint(allocator, namespace ++ "{s}", .{id});
}
pub fn forwardKey(allocator: std.mem.Allocator, from: []const u8, id: []const u8) ![]u8 {
    return legacyKey(allocator, forward_namespace, from, id);
}
pub fn reverseKey(allocator: std.mem.Allocator, to: []const u8, id: []const u8) ![]u8 {
    return legacyKey(allocator, reverse_namespace, to, id);
}
pub const KeyParts = struct { endpoint_id: []const u8, edge_id: []const u8 };
pub fn decodeForwardKey(bytes: []const u8) !KeyParts {
    return decodeLegacyKey(bytes, forward_namespace);
}
pub fn decodeReverseKey(bytes: []const u8) !KeyParts {
    return decodeLegacyKey(bytes, reverse_namespace);
}
fn legacyKey(allocator: std.mem.Allocator, prefix: []const u8, endpoint_id: []const u8, edge_id: []const u8) ![]u8 {
    try validId(endpoint_id);
    try validId(edge_id);
    const bytes = try std.fmt.allocPrint(allocator, "{s}{s}/{s}", .{ prefix, endpoint_id, edge_id });
    errdefer allocator.free(bytes);
    const parts = try decodeLegacyKey(bytes, prefix);
    if (parts.endpoint_id.len != endpoint_id.len) return error.InvalidRelation;
    return bytes;
}
fn decodeLegacyKey(bytes: []const u8, prefix: []const u8) !KeyParts {
    if (!std.mem.startsWith(u8, bytes, prefix)) return error.InvalidRelation;
    const tuple = bytes[prefix.len..];
    var parts = std.mem.splitScalar(u8, tuple, '/');
    const first = parts.next().?;
    const second = parts.next() orelse return error.InvalidRelation;
    var endpoint_len = first.len;
    if (parts.next()) |third| {
        // Canonical document addresses have exactly two literal separators.
        // Keep their legacy bytes even when the relation ID contains slashes.
        if (!std.mem.startsWith(u8, tuple, document.namespace) or second.len == 0 or third.len == 0 or parts.next() == null)
            return error.InvalidRelation;
        endpoint_len += 2 + second.len + third.len;
    }
    const endpoint_id = tuple[0..endpoint_len];
    const edge_id = tuple[endpoint_len + 1 ..];
    try validId(endpoint_id);
    try validId(edge_id);
    return .{ .endpoint_id = endpoint_id, .edge_id = edge_id };
}
/// Versioned length-prefixed tuple for arbitrary valid byte IDs.
/// Activation requires coordinated migration.
pub fn forwardKeyV2(allocator: std.mem.Allocator, from: []const u8, id: []const u8) ![]u8 {
    return versionedKey(allocator, versioned_forward_namespace, from, id);
}
pub fn reverseKeyV2(allocator: std.mem.Allocator, to: []const u8, id: []const u8) ![]u8 {
    return versionedKey(allocator, versioned_reverse_namespace, to, id);
}
pub const KeyPartsV2 = KeyParts;
pub fn decodeForwardKeyV2(bytes: []const u8) !KeyPartsV2 {
    return decodeVersionedKey(bytes, versioned_forward_namespace);
}
pub fn decodeReverseKeyV2(bytes: []const u8) !KeyPartsV2 {
    return decodeVersionedKey(bytes, versioned_reverse_namespace);
}
fn decodeVersionedKey(bytes: []const u8, prefix: []const u8) !KeyPartsV2 {
    if (!std.mem.startsWith(u8, bytes, prefix)) return error.InvalidRelation;
    var rest = bytes[prefix.len..];
    if (rest.len < 2) return error.InvalidRelation;
    const endpoint_len = std.mem.readInt(u16, rest[0..2], .big);
    rest = rest[2..];
    if (endpoint_len == 0 or endpoint_len > 160 or rest.len < endpoint_len + 2) return error.InvalidRelation;
    const endpoint_id = rest[0..endpoint_len];
    rest = rest[endpoint_len..];
    const id_len = std.mem.readInt(u16, rest[0..2], .big);
    rest = rest[2..];
    if (id_len == 0 or id_len > 160 or rest.len != id_len) return error.InvalidRelation;
    return .{ .endpoint_id = endpoint_id, .edge_id = rest };
}
fn versionedKey(allocator: std.mem.Allocator, prefix: []const u8, endpoint_id: []const u8, edge_id: []const u8) ![]u8 {
    try validId(endpoint_id);
    try validId(edge_id);
    const out = try allocator.alloc(u8, prefix.len + 2 + endpoint_id.len + 2 + edge_id.len);
    @memcpy(out[0..prefix.len], prefix);
    std.mem.writeInt(u16, out[prefix.len..][0..2], @intCast(endpoint_id.len), .big);
    @memcpy(out[prefix.len + 2 ..][0..endpoint_id.len], endpoint_id);
    const id_start = prefix.len + 2 + endpoint_id.len;
    std.mem.writeInt(u16, out[id_start..][0..2], @intCast(edge_id.len), .big);
    @memcpy(out[id_start + 2 ..], edge_id);
    return out;
}
pub fn encode(allocator: std.mem.Allocator, edge: Edge) ![]u8 {
    try valid(edge);
    var scratch = std.heap.ArenaAllocator.init(allocator);
    defer scratch.deinit();
    const properties = try document.parseBody(scratch.allocator(), edge.properties_json);
    return std.json.Stringify.valueAlloc(allocator, .{ .id = edge.id, .from = edge.from, .to = edge.to, .kind = edge.kind, .properties = properties }, .{});
}

pub fn validateCreate(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, edge: Edge) !void {
    try valid(edge);
    const relation_key = try key(allocator, edge.id);
    defer allocator.free(relation_key);
    if (snapshot.get(relation_key) != null) return error.RelationExists;
    try endpoint(snapshot, edge.from);
    try endpoint(snapshot, edge.to);
}
/// Lowers the authoritative edge and both derived index entries together.
pub fn createPlan(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, edge: Edge) !Lowered {
    try validateCreate(allocator, snapshot, edge);
    const mutations = try allocator.alloc(state.Mutation, 3);
    errdefer allocator.free(mutations);
    const edge_key = try key(allocator, edge.id);
    errdefer allocator.free(edge_key);
    const encoded = try encode(allocator, edge);
    errdefer allocator.free(encoded);
    const forward_key = try forwardKey(allocator, edge.from, edge.id);
    errdefer allocator.free(forward_key);
    const reverse_key = try reverseKey(allocator, edge.to, edge.id);
    errdefer allocator.free(reverse_key);
    const forward_value = try allocator.dupe(u8, edge.id);
    errdefer allocator.free(forward_value);
    const reverse_value = try allocator.dupe(u8, edge.id);
    errdefer allocator.free(reverse_value);
    mutations[0] = .{ .create = .{ .key = edge_key, .value = encoded } };
    mutations[1] = .{ .create = .{ .key = forward_key, .value = forward_value } };
    mutations[2] = .{ .create = .{ .key = reverse_key, .value = reverse_value } };
    return .{ .allocator = allocator, .mutations = mutations };
}
const EdgeRef = struct { id: []const u8, from: []u8, to: []u8 };
const WireIds = struct { id: []const u8, from: []const u8, to: []const u8, kind: []const u8 };
const WireEndpoint = struct { id: []const u8, collection: []const u8, deleted: bool };
const Axis = enum { forward, reverse };

fn axisId(edge: EdgeRef, axis: Axis) []const u8 {
    return if (axis == .forward) edge.from else edge.to;
}
fn firstFor(edges: []const EdgeRef, sorted: []const usize, target: []const u8, axis: Axis) ?usize {
    var lo: usize = 0;
    var hi = sorted.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (std.mem.order(u8, axisId(edges[sorted[mid]], axis), target) == .lt) lo = mid + 1 else hi = mid;
    }
    return if (lo < sorted.len and std.mem.eql(u8, axisId(edges[sorted[lo]], axis), target)) lo else null;
}
fn lessId(edges: []const EdgeRef, a: usize, b: usize) bool {
    return std.mem.lessThan(u8, edges[a].id, edges[b].id);
}
fn lessFrom(edges: []const EdgeRef, a: usize, b: usize) bool {
    const order = std.mem.order(u8, edges[a].from, edges[b].from);
    return if (order == .eq) lessId(edges, a, b) else order == .lt;
}
fn lessTo(edges: []const EdgeRef, a: usize, b: usize) bool {
    const order = std.mem.order(u8, edges[a].to, edges[b].to);
    return if (order == .eq) lessId(edges, a, b) else order == .lt;
}

/// A caller-owned adjacency view over one retained immutable snapshot. It
/// validates authoritative relations once, including endpoint bindings, before
/// any indexed lookup. Raw writes and legacy missing indexes cannot omit edges.
pub const VerifiedView = struct {
    allocator: std.mem.Allocator,
    snapshot: state.Snapshot,
    edges: std.array_list.Managed(EdgeRef),
    forward: std.array_list.Managed(usize),
    reverse: std.array_list.Managed(usize),
    audit_records: usize = 0,

    pub fn init(allocator: std.mem.Allocator, source: *const state.Snapshot) !VerifiedView {
        var view: VerifiedView = .{
            .allocator = allocator,
            .snapshot = source.clone(),
            .edges = std.array_list.Managed(EdgeRef).init(allocator),
            .forward = std.array_list.Managed(usize).init(allocator),
            .reverse = std.array_list.Managed(usize).init(allocator),
        };
        errdefer view.deinit();
        // Reuse bounded parse storage; a request arena/FBA must not accumulate
        // one document decode allocation per audited relation.
        var parse_bytes: [128 * 1024]u8 = undefined;
        var parse_scratch = std.heap.FixedBufferAllocator.init(&parse_bytes);
        var relation_bytes: [128 * 1024]u8 = undefined;
        var relation_scratch = std.heap.FixedBufferAllocator.init(&relation_bytes);
        var it = view.snapshot.data.iteratorFrom(namespace);
        defer it.deinit();
        while (it.next()) |entry| {
            if (!std.mem.startsWith(u8, entry.key, namespace)) break;
            if (view.audit_records == 100_000) return error.LimitExceeded;
            view.audit_records += 1;
            relation_scratch.reset();
            parse_scratch.reset();
            const ids = try auditRecord(&view.snapshot, entry.key, entry.value, relation_scratch.allocator(), &parse_scratch);
            const id = entry.key[namespace.len..];
            {
                const from = try allocator.dupe(u8, ids.from);
                errdefer allocator.free(from);
                const to = try allocator.dupe(u8, ids.to);
                errdefer allocator.free(to);
                try view.edges.append(.{ .id = id, .from = from, .to = to });
            }
        }
        try view.forward.ensureTotalCapacity(view.edges.items.len);
        try view.reverse.ensureTotalCapacity(view.edges.items.len);
        for (view.edges.items, 0..) |_, index| {
            view.forward.appendAssumeCapacity(index);
            view.reverse.appendAssumeCapacity(index);
        }
        std.mem.sort(usize, view.forward.items, view.edges.items, lessFrom);
        std.mem.sort(usize, view.reverse.items, view.edges.items, lessTo);
        return view;
    }
    pub fn deinit(self: *VerifiedView) void {
        for (self.edges.items) |edge| {
            self.allocator.free(edge.from);
            self.allocator.free(edge.to);
        }
        self.forward.deinit();
        self.reverse.deinit();
        self.edges.deinit();
        self.snapshot.deinit();
    }
    fn firstForward(self: *const VerifiedView, id: []const u8) ?usize {
        return firstFor(self.edges.items, self.forward.items, id, .forward);
    }
    fn firstReverse(self: *const VerifiedView, id: []const u8) ?usize {
        return firstFor(self.edges.items, self.reverse.items, id, .reverse);
    }
    fn collectIncident(self: *const VerifiedView, result: *std.array_list.Managed(usize), id: []const u8) !void {
        if (self.firstForward(id)) |start| {
            for (self.forward.items[start..]) |index| {
                if (!std.mem.eql(u8, self.edges.items[index].from, id)) break;
                try result.append(index);
            }
        }
        if (self.firstReverse(id)) |start| {
            for (self.reverse.items[start..]) |index| {
                if (!std.mem.eql(u8, self.edges.items[index].to, id)) break;
                if (std.mem.eql(u8, self.edges.items[index].from, id)) continue;
                try result.append(index);
            }
        }
    }
    /// Expansion work excludes the one-time authoritative audit.
    pub fn traverse(self: *const VerifiedView, allocator: std.mem.Allocator, start: []const u8, limits: Limits, expanded_edges: ?*usize) !std.array_list.Managed([]u8) {
        if (expanded_edges) |counter| counter.* = 0;
        if (limits.max_nodes == 0) return error.LimitExceeded;
        var output = std.array_list.Managed([]u8).init(allocator);
        errdefer {
            for (output.items) |id| allocator.free(id);
            output.deinit();
        }
        var queue = std.array_list.Managed(struct { id: []const u8, depth: usize }).init(allocator);
        defer queue.deinit();
        var seen = std.StringHashMap(void).init(allocator);
        defer seen.deinit();
        try queue.append(.{ .id = start, .depth = 0 });
        try seen.put(start, {});
        var head: usize = 0;
        var traversed_edges: usize = 0;
        while (head < queue.items.len) : (head += 1) {
            const item = queue.items[head];
            if (output.items.len == limits.max_nodes) return error.LimitExceeded;
            {
                const owned_id = try allocator.dupe(u8, item.id);
                errdefer allocator.free(owned_id);
                try output.append(owned_id);
            }
            if (item.depth == limits.max_hops) continue;
            const first = self.firstForward(item.id) orelse continue;
            for (self.forward.items[first..]) |index| {
                const edge = self.edges.items[index];
                if (!std.mem.eql(u8, edge.from, item.id)) break;
                traversed_edges += 1;
                if (expanded_edges) |counter| counter.* += 1;
                if (traversed_edges > limits.max_edges) return error.LimitExceeded;
                if (!seen.contains(edge.to)) {
                    if (seen.count() == limits.max_nodes) return error.LimitExceeded;
                    try queue.append(.{ .id = edge.to, .depth = item.depth + 1 });
                    try seen.put(edge.to, {});
                }
            }
        }
        return output;
    }
};

/// Validated IDs borrow encoded bytes or relation_allocator storage. That storage
/// must survive consumption; endpoint_scratch is reset before each endpoint and must be independent.
/// Preserves VerifiedView's original structural and endpoint audit semantics.
pub const AuditedIds = struct { id: []const u8, from: []const u8, to: []const u8, kind: []const u8 };
pub fn auditRecord(snapshot: *const state.Snapshot, address: []const u8, encoded: []const u8, relation_allocator: std.mem.Allocator, endpoint_scratch: *std.heap.FixedBufferAllocator) !AuditedIds {
    if (!std.mem.startsWith(u8, address, namespace) or encoded.len > max_audit_relation_bytes) return error.InvalidRelationRecord;
    const id = address[namespace.len..];
    const parsed = std.json.parseFromSliceLeaky(WireIds, relation_allocator, encoded, .{ .ignore_unknown_fields = true, .duplicate_field_behavior = .@"error" }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRelationRecord,
    };
    validId(id) catch return error.InvalidRelationRecord;
    validId(parsed.from) catch return error.InvalidRelationRecord;
    validId(parsed.to) catch return error.InvalidRelationRecord;
    validId(parsed.kind) catch return error.InvalidRelationRecord;
    if (!std.mem.eql(u8, id, parsed.id)) return error.InvalidRelationRecord;
    endpoint_scratch.reset();
    try auditEndpoint(snapshot, parsed.from, endpoint_scratch.allocator());
    endpoint_scratch.reset();
    try auditEndpoint(snapshot, parsed.to, endpoint_scratch.allocator());
    return .{ .id = parsed.id, .from = parsed.from, .to = parsed.to, .kind = parsed.kind };
}

fn auditEndpoint(snapshot: *const state.Snapshot, id: []const u8, allocator: std.mem.Allocator) !void {
    const value = snapshot.get(id) orelse return error.InvalidRelationRecord;
    if (value.len > document.max_document_bytes) return error.InvalidRelationRecord;
    var parsed = std.json.parseFromSlice(WireEndpoint, allocator, value, .{ .ignore_unknown_fields = true, .duplicate_field_behavior = .@"error" }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRelationRecord,
    };
    defer parsed.deinit();
    if (parsed.value.deleted) return error.InvalidRelationRecord;
    const canonical = document.key(allocator, parsed.value.collection, parsed.value.id) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidRelationRecord,
    };
    defer allocator.free(canonical);
    if (!std.mem.eql(u8, id, canonical)) return error.InvalidRelationRecord;
}

pub fn canDeleteEndpoint(snapshot: *const state.Snapshot, endpoint_id: []const u8) !void {
    return canDeleteEndpointSource(.{ .ram = snapshot }, endpoint_id, null, null, null);
}
pub fn canDeleteEndpointSource(source: read.Source, endpoint_id: []const u8, physical: ?*read.Work, reservation: ?read.BufferReservation, max_visited: ?usize) !void {
    // One bounded temporary buffer; native ownership uses the same counted
    // allocator as its cursor. Parsing still resets between relation records.
    const allocator = if (reservation) |owner| owner.allocator else switch (source) {
        .ram => |snapshot| snapshot.data.allocator,
        .disk => return error.WorkingBudgetRequired,
        .overlay => |overlay| switch (overlay.base) {
            .ram => |snapshot| snapshot.data.allocator,
            .disk => return error.WorkingBudgetRequired,
            .overlay => return error.NestedOverlay,
        },
    };
    const parse_bytes = try allocator.alloc(u8, 128 * 1024);
    defer allocator.free(parse_bytes);
    var scratch = std.heap.FixedBufferAllocator.init(parse_bytes);
    var it = try source.range(namespace, null, physical, reservation);
    var visited: usize = 0;
    defer it.deinit();
    while (try it.next()) |entry| {
        if (max_visited) |cap| if (visited == cap) return error.LimitExceeded;
        visited += 1;
        if (!std.mem.startsWith(u8, entry.key, namespace)) break;
        if (entry.value.len > max_audit_relation_bytes) return error.InvalidRelationRecord;
        scratch.reset();
        try source.checkJson(scratch.allocator(), entry.value);
        var parsed = std.json.parseFromSlice(WireIds, scratch.allocator(), entry.value, .{ .ignore_unknown_fields = true, .duplicate_field_behavior = .@"error" }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidRelationRecord,
        };
        defer parsed.deinit();
        const ids = parsed.value;
        const id = entry.key[namespace.len..];
        validId(id) catch return error.InvalidRelationRecord;
        validId(ids.from) catch return error.InvalidRelationRecord;
        validId(ids.to) catch return error.InvalidRelationRecord;
        validId(ids.kind) catch return error.InvalidRelationRecord;
        if (!std.mem.eql(u8, id, ids.id)) return error.InvalidRelationRecord;
        if (std.mem.eql(u8, ids.from, endpoint_id) or std.mem.eql(u8, ids.to, endpoint_id)) return error.IncidentEdges;
    }
}
/// Lowers an endpoint delete only when every incident edge and both indexes are
/// deleted in the same engine batch. This makes partial graph deletion impossible.
pub fn deleteWithEdgesPlan(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, endpoint_key: []const u8) !Lowered {
    var view = try VerifiedView.init(allocator, snapshot);
    defer view.deinit();
    var incident = std.array_list.Managed(usize).init(allocator);
    defer incident.deinit();
    try view.collectIncident(&incident, endpoint_key);
    std.mem.sort(usize, incident.items, view.edges.items, lessId);
    const edge_mutations = std.math.mul(usize, incident.items.len, 3) catch return error.LimitExceeded;
    const mutations = try allocator.alloc(state.Mutation, std.math.add(usize, edge_mutations, 1) catch return error.LimitExceeded);
    var count: usize = 0;
    errdefer {
        for (mutations[0..count]) |mutation| switch (mutation) {
            .create, .put => |entry| {
                allocator.free(@constCast(entry.key));
                allocator.free(@constCast(entry.value));
            },
            .delete => |key_value| allocator.free(@constCast(key_value)),
        };
        allocator.free(mutations);
    }
    mutations[count] = .{ .delete = try allocator.dupe(u8, endpoint_key) };
    count += 1;
    for (incident.items) |index| {
        const edge = view.edges.items[index];
        mutations[count] = .{ .delete = try key(allocator, edge.id) };
        count += 1;
        mutations[count] = .{ .delete = try forwardKey(allocator, edge.from, edge.id) };
        count += 1;
        mutations[count] = .{ .delete = try reverseKey(allocator, edge.to, edge.id) };
        count += 1;
    }
    return .{ .allocator = allocator, .mutations = mutations };
}
/// Stable breadth-first relation traversal. `visited` deduplicates nodes so cycles terminate.
pub fn traverse(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, start: []const u8, limits: Limits) !std.array_list.Managed([]u8) {
    var view = try VerifiedView.init(allocator, snapshot);
    defer view.deinit();
    return view.traverse(allocator, start, limits, null);
}
fn endpoint(snapshot: *const state.Snapshot, id: []const u8) !void {
    const value = snapshot.get(id) orelse return error.EndpointMissing;
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const decoded = document.decode(arena.allocator(), value) catch return error.EndpointMissing;
    if (decoded.header.deleted) return error.EndpointDeleted;
}
fn valid(edge: Edge) !void {
    try validId(edge.id);
    try validId(edge.from);
    try validId(edge.to);
    try validId(edge.kind);
}
fn validId(value: []const u8) !void {
    if (value.len == 0 or value.len > 160) return error.InvalidRelation;
}
