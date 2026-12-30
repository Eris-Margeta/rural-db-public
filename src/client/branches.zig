//! Owned public branch lineage; this DTO does not import engine state.
const std = @import("std");
const client = @import("client.zig");
const Session = @import("session.zig").Session;
const view = @import("view.zig");
const contracts = @import("../product/contracts.zig");
const wire = @import("../product/wire.zig");
const A = std.mem.Allocator;
pub const Entry = struct { id: u64, parent_id: ?u64, base_head: u64, created_sequence: u64, head: u64, deleted: bool, record_count: u64 };
pub const Snapshot = struct {
    arena: std.heap.ArenaAllocator,
    stamp: contracts.ViewStamp,
    entries: []const Entry,
    observed_sequence: u64,
    pub fn deinit(self: *Snapshot) void {
        self.arena.deinit();
        self.* = undefined;
    }
};
pub fn load(a: A, io: std.Io, directory: []const u8, expected_store: ?[16]u8) !Snapshot {
    const session = try Session.load(a, io, directory);
    if (expected_store) |store| if (!std.mem.eql(u8, &store, &session.descriptor.store_id)) return error.StoreIdentityMismatch;
    var identity: [16]u8 = undefined;
    try io.randomSecure(&identity);
    const raw = try std.json.Stringify.valueAlloc(a, .{ .protocol = client.protocol, .request_id = &std.fmt.bytesToHex(identity, .lower), .branch_id = "1", .operation = "branches", .arguments = struct {}{} }, .{});
    defer a.free(raw);
    var response = try session.sendBounded(a, io, .query, raw, 10_000, 1024 * 1024);
    defer response.deinit();
    return decode(a, &response, session.descriptor.store_id);
}
fn object(value: std.json.Value, count: usize) !std.json.ObjectMap {
    return if (value == .object and value.object.count() == count) value.object else error.InvalidBranches;
}
fn field(o: std.json.ObjectMap, key: []const u8) !std.json.Value {
    return o.get(key) orelse error.InvalidBranches;
}
fn decimal(v: std.json.Value) !u64 {
    return if (v == .string) wire.parseDecimal(v.string) else error.InvalidBranches;
}
fn number(o: std.json.ObjectMap, key: []const u8) !u64 {
    return decimal(try field(o, key));
}
fn find(entries: []const Entry, id: u64) ?usize {
    var low: usize = 0;
    var high = entries.len;
    while (low < high) {
        const mid = low + (high - low) / 2;
        if (entries[mid].id == id) return mid;
        if (entries[mid].id < id) low = mid + 1 else high = mid;
    }
    return null;
}
pub fn decode(a: A, response: *const client.Response, store: [16]u8) !Snapshot {
    const stamp = try view.decodeStamp(response, store, 1);
    if (stamp.schema_version != 1 or stamp.metric_version != 0) return error.InvalidBranches;
    const root = response.parsed.value.object;
    const result = try object(try field(root, "result"), 2);
    const observed = try number(result, "observed_sequence");
    if (observed != stamp.coverage_position or stamp.snapshot > observed or stamp.authority_epoch > observed) return error.InvalidBranches;
    const rows = try field(result, "branches");
    if (rows != .array or rows.array.items.len == 0 or rows.array.items.len > 1024) return error.InvalidBranches;
    var arena = std.heap.ArenaAllocator.init(a);
    errdefer arena.deinit();
    const entries = try arena.allocator().alloc(Entry, rows.array.items.len);
    for (rows.array.items, entries, 0..) |value, *entry, index| {
        const o = try object(value, 7);
        const parent = try field(o, "parent_id");
        const deleted = try field(o, "deleted");
        if (deleted != .bool) return error.InvalidBranches;
        entry.* = .{ .id = try number(o, "id"), .parent_id = if (parent == .null) null else try decimal(parent), .base_head = try number(o, "base_head"), .created_sequence = try number(o, "created_sequence"), .head = try number(o, "head"), .deleted = deleted.bool, .record_count = try number(o, "record_count") };
        if (!contracts.isDataBranch(entry.id) or (index > 0 and entries[index - 1].id >= entry.id) or entry.head > observed or entry.created_sequence > observed or entry.base_head > observed) return error.InvalidBranches;
    }
    const main = entries[0];
    if (main.id != 1 or main.deleted or main.parent_id != null or main.base_head != 0 or main.created_sequence != 0 or main.head != stamp.snapshot) return error.InvalidBranches;
    for (entries[1..]) |entry| {
        const parent = entry.parent_id orelse return error.InvalidBranches;
        const parent_index = find(entries, parent) orelse return error.InvalidBranches;
        var cursor = parent_index;
        var steps: usize = 0;
        while (entries[cursor].parent_id) |ancestor| {
            if (entries[cursor].id == entry.id or steps >= entries.len) return error.CyclicBranches;
            cursor = find(entries, ancestor) orelse return error.InvalidBranches;
            steps += 1;
        }
        const ancestor = entries[parent_index];
        if (!contracts.isDataBranch(parent) or entry.base_head < ancestor.created_sequence or entry.created_sequence <= ancestor.created_sequence or entry.base_head > ancestor.head or entry.base_head >= entry.created_sequence or entry.created_sequence > entry.head) return error.InvalidBranches;
    }
    return .{ .arena = arena, .stamp = stamp, .entries = entries, .observed_sequence = observed };
}
