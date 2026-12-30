//! Owned authoritative outgoing edges, never inferred from document projections.
const std = @import("std");
const client = @import("client.zig");
const Session = @import("session.zig").Session;
const view = @import("view.zig");
const document = @import("../model/document.zig");
const graph = @import("../graph/relations.zig");
const contracts = @import("../product/contracts.zig");
const A = std.mem.Allocator;
const Value = std.json.Value;
pub const max_edges = 200;
pub const max_bytes = 64 * 1024;
pub const Edge = struct { id: []const u8, from: []const u8, to: []const u8, kind: []const u8, properties: Value };
pub const Snapshot = struct {
    // Pure decode has no admission discovery; only an authenticated async load fills this.
    receipt_epoch: ?u64 = null,
    arena: std.heap.ArenaAllocator,
    stamp: contracts.ViewStamp,
    source: []const u8,
    edges: []Edge,
    pub fn deinit(self: *Snapshot) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

pub fn load(a: A, io: std.Io, directory: []const u8, expected_store: ?[16]u8, branch: u64, source: []const u8) !Snapshot {
    try document.validateKey(a, source);
    const session = try Session.load(a, io, directory);
    if (expected_store) |expected| if (!std.mem.eql(u8, &expected, &session.descriptor.store_id)) return error.StoreIdentityMismatch;
    const receipt_epoch = try session.currentReceiptEpoch(a, io);
    var identity: [16]u8 = undefined;
    try io.randomSecure(&identity);
    const request = std.fmt.bytesToHex(identity, .lower);
    var branch_buf: [20]u8 = undefined;
    const raw = try std.json.Stringify.valueAlloc(a, .{ .protocol = client.protocol, .request_id = &request, .branch_id = try std.fmt.bufPrint(&branch_buf, "{d}", .{branch}), .operation = "relations", .arguments = .{ .from = source } }, .{});
    defer a.free(raw);
    var response = try session.send(a, io, .query, raw, 10_000);
    defer response.deinit();
    var snapshot = try decode(a, &response, session.descriptor.store_id, branch, source);
    snapshot.receipt_epoch = receipt_epoch;
    return snapshot;
}

pub fn decode(a: A, response: *const client.Response, expected_store: [16]u8, branch: u64, source: []const u8) !Snapshot {
    try document.validateKey(a, source);
    const stamp = try view.decodeStamp(response, expected_store, branch);
    const result = response.parsed.value.object.get("result") orelse return error.InvalidRelations;
    if (result != .array) return error.InvalidRelations;
    if (result.array.items.len > max_edges) return error.RelationsTooLarge;
    var arena = std.heap.ArenaAllocator.init(a);
    errdefer arena.deinit();
    const owned = arena.allocator();
    const retained_source = try owned.dupe(u8, source);
    const edges = try owned.alloc(Edge, result.array.items.len);
    var total: usize = 0;
    for (result.array.items, edges, 0..) |value, *edge, index| {
        if (value != .object or value.object.count() != 5) return error.InvalidRelations;
        const obj = value.object;
        const id = try string(obj, "id");
        const from = try string(obj, "from");
        const to = try string(obj, "to");
        const kind = try string(obj, "kind");
        const properties = obj.get("properties") orelse return error.InvalidRelations;
        if (properties != .object or !std.mem.eql(u8, from, source)) return error.InvalidRelations;
        try document.validateKey(a, from);
        try document.validateKey(a, to);
        for (edges[0..index]) |prior| if (std.mem.eql(u8, prior.id, id)) return error.DuplicateIdentity;
        // The graph encoder owns existing ID/kind/edge shape semantics. Its
        // canonical per-edge bytes define the same 64 KiB aggregate budget.
        var scratch = std.heap.ArenaAllocator.init(a);
        defer scratch.deinit();
        const temp = scratch.allocator();
        const properties_json = try std.json.Stringify.valueAlloc(temp, properties, .{});
        _ = try graph.encode(temp, .{ .id = id, .from = from, .to = to, .kind = kind, .properties_json = properties_json });
        const canonical = try std.json.Stringify.valueAlloc(temp, Edge{ .id = id, .from = from, .to = to, .kind = kind, .properties = properties }, .{});
        if (canonical.len > max_bytes -| total) return error.RelationsTooLarge;
        total += canonical.len;
        const bytes = try owned.dupe(u8, canonical);
        const parsed = try std.json.parseFromSliceLeaky(Edge, owned, bytes, .{ .allocate = .alloc_always, .duplicate_field_behavior = .@"error", .parse_numbers = false });
        edge.* = parsed;
    }
    return .{ .arena = arena, .stamp = stamp, .source = retained_source, .edges = edges };
}
fn string(object: std.json.ObjectMap, name: []const u8) ![]const u8 {
    const value = object.get(name) orelse return error.InvalidRelations;
    return if (value == .string) value.string else error.InvalidRelations;
}
