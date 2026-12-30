//! Owned, bounded compare observations; never authority to commit a merge.
const std = @import("std");
const client = @import("client.zig");
const Session = @import("session.zig").Session;
const view = @import("view.zig");
const contracts = @import("../product/contracts.zig");
const wire = @import("../product/wire.zig");
const document = @import("../model/document.zig");
const A = std.mem.Allocator;
pub const Query = struct { source_branch_id: u64, source_head: u64, target_branch_id: u64, target_head: u64, collection: []const u8 };
pub const Change = struct { id: []const u8, kind: enum { update, conflict }, base_body: std.json.Value, source_body: std.json.Value, target_body: std.json.Value };
pub const Snapshot = struct {
    // Pure decode has no admission discovery; only an authenticated async load fills this.
    receipt_epoch: ?u64 = null,
    arena: std.heap.ArenaAllocator,
    stamp: contracts.ViewStamp,
    query: Query,
    base_head: u64,
    plan_hash: [32]u8,
    changes: []const Change,
    pub fn deinit(self: *Snapshot) void {
        self.arena.deinit();
        self.* = undefined;
    }
};
pub fn validateQuery(q: Query) !void {
    if (!contracts.isDataBranch(q.source_branch_id) or !contracts.isDataBranch(q.target_branch_id) or q.source_branch_id == q.target_branch_id) return error.InvalidMerge;
    try document.validateAddress(q.collection, "compare");
}
pub fn load(a: A, io: std.Io, directory: []const u8, expected_store: ?[16]u8, q: Query) !Snapshot {
    try validateQuery(q);
    const session = try Session.load(a, io, directory);
    if (expected_store) |store| if (!std.mem.eql(u8, &store, &session.descriptor.store_id)) return error.StoreIdentityMismatch;
    const receipt_epoch = try session.currentReceiptEpoch(a, io);
    var identity: [16]u8 = undefined;
    try io.randomSecure(&identity);
    var source: [20]u8 = undefined;
    var target: [20]u8 = undefined;
    var sh: [20]u8 = undefined;
    var th: [20]u8 = undefined;
    const raw = try std.json.Stringify.valueAlloc(a, .{ .protocol = client.protocol, .request_id = &std.fmt.bytesToHex(identity, .lower), .branch_id = try std.fmt.bufPrint(&target, "{d}", .{q.target_branch_id}), .operation = "compare", .arguments = .{ .source_branch_id = try std.fmt.bufPrint(&source, "{d}", .{q.source_branch_id}), .source_head = try std.fmt.bufPrint(&sh, "{d}", .{q.source_head}), .target_head = try std.fmt.bufPrint(&th, "{d}", .{q.target_head}), .collection = q.collection } }, .{});
    defer a.free(raw);
    var response = try session.sendBounded(a, io, .query, raw, 10_000, 1024 * 1024);
    defer response.deinit();
    var snapshot = try decode(a, &response, session.descriptor.store_id, q);
    snapshot.receipt_epoch = receipt_epoch;
    return snapshot;
}
fn object(v: std.json.Value, n: usize) !std.json.ObjectMap {
    return if (v == .object and v.object.count() == n) v.object else error.InvalidMerge;
}
fn field(o: std.json.ObjectMap, k: []const u8) !std.json.Value {
    return o.get(k) orelse error.InvalidMerge;
}
fn string(o: std.json.ObjectMap, k: []const u8) ![]const u8 {
    const v = try field(o, k);
    return if (v == .string) v.string else error.InvalidMerge;
}
fn number(o: std.json.ObjectMap, k: []const u8) !u64 {
    return wire.parseDecimal(try string(o, k));
}
fn depth(v: std.json.Value, level: usize) !void {
    if (level > 16) return error.InvalidMerge;
    switch (v) {
        .object => |o| for (o.values()) |child| {
            try depth(child, level + 1);
        },
        .array => |rows| for (rows.items) |child| {
            try depth(child, level + 1);
        },
        .integer, .float => return error.InvalidMerge,
        else => {},
    }
}
fn body(a: A, o: std.json.ObjectMap, k: []const u8) !std.json.Value {
    const value = try field(o, k);
    if (value != .object) return error.InvalidMerge;
    try depth(value, 0);
    var storage: [64 * 1024]u8 = undefined;
    var writer = std.Io.Writer.fixed(&storage);
    std.json.Stringify.value(value, .{}, &writer) catch return error.InvalidMerge;
    const raw = writer.buffered();
    return try std.json.parseFromSliceLeaky(std.json.Value, a, raw, .{ .allocate = .alloc_always, .parse_numbers = false, .duplicate_field_behavior = .@"error" });
}
pub fn decode(a: A, response: *const client.Response, store: [16]u8, q: Query) !Snapshot {
    try validateQuery(q);
    const stamp = try view.decodeStamp(response, store, q.target_branch_id);
    if (stamp.snapshot != q.target_head or stamp.schema_version != 1 or stamp.metric_version != 0 or stamp.coverage_position < q.source_head or stamp.coverage_position < q.target_head) return error.InvalidMerge;
    const root = try object(response.parsed.value, 6);
    const result = try object(try field(root, "result"), 9);
    if (!std.mem.eql(u8, try string(result, "semantic_version"), "1") or !std.mem.eql(u8, try string(result, "collection"), q.collection) or try number(result, "source_branch_id") != q.source_branch_id or try number(result, "target_branch_id") != q.target_branch_id or try number(result, "source_head") != q.source_head or try number(result, "target_head") != q.target_head) return error.InvalidMerge;
    const base = try number(result, "base_head");
    if (base > q.target_head or base >= q.source_head) return error.InvalidMerge;
    const hash = try string(result, "plan_hash");
    if (hash.len != 64) return error.InvalidMerge;
    for (hash) |c| if (!((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'))) return error.InvalidMerge;
    var digest: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&digest, hash);
    const rows = try field(result, "changes");
    if (rows != .array or rows.array.items.len > 128) return error.InvalidMerge;
    // Bound recursive traversal before serialization and any owned body parsing.
    for (rows.array.items) |row| {
        const fields = try object(row, 5);
        try document.validateAddress(q.collection, try string(fields, "id"));
        const kind = try string(fields, "kind");
        if (!std.mem.eql(u8, kind, "update") and !std.mem.eql(u8, kind, "conflict")) return error.InvalidMerge;
        inline for (.{ "base_body", "source_body", "target_body" }) |key| {
            const value = try field(fields, key);
            if (value != .object) return error.InvalidMerge;
            try depth(value, 0);
        }
    }
    const response_buffer = try a.alloc(u8, 1024 * 1024);
    defer a.free(response_buffer);
    var response_writer = std.Io.Writer.fixed(response_buffer);
    std.json.Stringify.value(response.parsed.value, .{}, &response_writer) catch return error.InvalidMerge;
    var arena = std.heap.ArenaAllocator.init(a);
    errdefer arena.deinit();
    const owned = arena.allocator();
    const changes = try owned.alloc(Change, rows.array.items.len);

    for (rows.array.items, changes, 0..) |row, *change, i| {
        const o = try object(row, 5);
        const id = try string(o, "id");
        try document.validateAddress(q.collection, id);
        if (i > 0 and std.mem.order(u8, changes[i - 1].id, id) != .lt) return error.InvalidMerge;
        const kind = try string(o, "kind");
        change.* = .{ .id = try owned.dupe(u8, id), .kind = if (std.mem.eql(u8, kind, "update")) .update else if (std.mem.eql(u8, kind, "conflict")) .conflict else return error.InvalidMerge, .base_body = try body(owned, o, "base_body"), .source_body = try body(owned, o, "source_body"), .target_body = try body(owned, o, "target_body") };
    }
    var query = q;
    query.collection = try owned.dupe(u8, q.collection);
    return .{ .arena = arena, .stamp = stamp, .query = query, .base_head = base, .plan_hash = digest, .changes = changes };
}
