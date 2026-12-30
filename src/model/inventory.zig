//! Internal immutable-snapshot membership. Raw continuations confer no authority.
const std = @import("std");
const state = @import("../engine/state.zig");
const document = @import("document.zig");
const catalog = @import("catalog.zig");
const query = @import("../query/execute.zig");
const relations = @import("../graph/relations.zig");
pub const Limits = query.DocumentPageLimits;
pub const Request = struct { branch_id: u64, after_key: ?[]const u8 = null };
pub const CollectionRow = struct { key: []u8, collection: []u8, schema_present: bool, documents_present: bool };
pub const RelationRow = struct { key: []u8, encoded: []u8 };
pub const CollectionPage = Page(CollectionRow);
pub const RelationPage = Page(RelationRow);
fn Page(comptime Row: type) type {
    return struct {
        rows: std.array_list.Managed(Row),
        continuation: ?[]u8 = null,
        complete: bool = false,
        visited: usize = 0,
        pub fn deinit(self: *@This()) void {
            const a = self.rows.allocator;
            for (self.rows.items) |row| {
                a.free(row.key);
                if (Row == CollectionRow) a.free(row.collection) else a.free(row.encoded);
            }
            if (self.continuation) |key| a.free(key);
            self.rows.deinit();
            self.* = undefined;
        }
    };
}
fn check(limits: Limits) !void {
    if (limits.budget) |budget| try budget.checkpoint(budget.context);
}
fn admit(snapshot: *const state.Snapshot, request: Request, limits: Limits) !void {
    try check(limits);
    if (request.branch_id == 0 or request.branch_id == 2 or snapshot.branch_id != request.branch_id) return error.InvalidBranch;
    if (limits.max_rows == 0 or limits.max_rows > 200 or limits.max_bytes > 65536 or limits.max_visited == 0 or limits.max_visited > 100000) return error.LimitExceeded;
}
fn visit(count: *usize, limits: Limits) !void {
    try check(limits);
    if (count.* == limits.max_visited) return error.LimitExceeded;
    count.* += 1;
}
// Identifiers have at most 160 bytes; escaped collections have at most 480.
const Candidate = struct {
    key: [487]u8 = undefined,
    key_len: usize = 0,
    name: [160]u8 = undefined,
    name_len: usize = 0,
    schema_present: bool = false,
    documents_present: bool = false,
    fn address(self: *const Candidate) []const u8 {
        return self.key[0..self.key_len];
    }
};
fn collectionName(a: std.mem.Allocator, key: []const u8, storage: *[160]u8) ![]const u8 {
    if (!std.mem.startsWith(u8, key, "schema/")) return error.InvalidContinuation;
    var source = key[7..];
    var len: usize = 0;
    while (source.len != 0) {
        if (len == storage.len) return error.InvalidIdentifier;
        if (source[0] == '%') {
            if (!std.mem.startsWith(u8, source, "%2F")) return error.InvalidDocument;
            storage[len] = '/';
            source = source[3..];
        } else {
            storage[len] = source[0];
            source = source[1..];
        }
        len += 1;
    }
    const name = storage[0..len];
    const canonical = try catalog.key(a, name);
    defer a.free(canonical);
    if (!std.mem.eql(u8, key, canonical)) return error.InvalidDocument;
    return name;
}
fn offer(candidates: []Candidate, count: *usize, key: []const u8, name: []const u8, schema_present: bool) void {
    var at: usize = 0;
    while (at < count.* and std.mem.order(u8, candidates[at].address(), key) == .lt) : (at += 1) {}
    if (at < count.* and std.mem.eql(u8, candidates[at].address(), key)) {
        if (schema_present) candidates[at].schema_present = true else candidates[at].documents_present = true;
        return;
    }
    if (at == candidates.len) return;
    if (count.* < candidates.len) count.* += 1;
    var i = count.* - 1;
    while (i > at) : (i -= 1) candidates[i] = candidates[i - 1];
    candidates[at] = .{ .key_len = key.len, .name_len = name.len, .schema_present = schema_present, .documents_present = !schema_present };
    @memcpy(candidates[at].key[0..key.len], key);
    @memcpy(candidates[at].name[0..name.len], name);
}
pub fn collectionPage(a: std.mem.Allocator, snapshot: *const state.Snapshot, request: Request, limits: Limits) !CollectionPage {
    try admit(snapshot, request, limits);
    // Fixed-capacity metadata and resettable scratch, never corpus-sized state.
    const candidates = try a.alloc(Candidate, limits.max_rows + 1);
    defer a.free(candidates);
    const bytes = try a.alloc(u8, 512 * 1024);
    defer a.free(bytes);
    var scratch = std.heap.FixedBufferAllocator.init(bytes);
    if (request.after_key) |after| {
        var name: [160]u8 = undefined;
        _ = collectionName(scratch.allocator(), after, &name) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => return error.InvalidContinuation,
        };
    }
    var page: CollectionPage = .{ .rows = .init(a) };
    errdefer page.deinit();
    var count: usize = 0;
    for ([_][]const u8{ "schema/", document.namespace }) |prefix| {
        var iterator = snapshot.data.iteratorFrom(prefix);
        defer iterator.deinit();
        while (iterator.next()) |entry| {
            if (!std.mem.startsWith(u8, entry.key, prefix)) break;
            try visit(&page.visited, limits);
            scratch.reset();
            const temp = scratch.allocator();
            var name_storage: [160]u8 = undefined;
            const is_schema = std.mem.eql(u8, prefix, "schema/");
            const name = if (is_schema) blk: {
                const result = try collectionName(temp, entry.key, &name_storage);
                _ = try catalog.decode(temp, entry.value);
                break :blk result;
            } else blk: {
                try document.validateKey(temp, entry.key);
                const decoded = try document.decodeBorrowed(temp, entry.value);
                const canonical = try document.key(temp, decoded.header.collection, decoded.header.id);
                if (!std.mem.eql(u8, canonical, entry.key)) return error.DocumentIdentityMismatch;
                break :blk decoded.header.collection;
            };
            const key = try catalog.key(temp, name);
            if (request.after_key) |after| if (std.mem.order(u8, key, after) != .gt) continue;
            offer(candidates, &count, key, name, is_schema);
        }
    }
    // A complete bounded candidate set needs no continuation at any row.
    var terminal_bytes: usize = 0;
    for (candidates[0..count]) |candidate| terminal_bytes += candidate.key_len + candidate.name_len;
    const terminal_page = count <= limits.max_rows and terminal_bytes <= limits.max_bytes;
    var used: usize = 0;
    for (candidates[0..count], 0..) |*candidate, index| {
        try check(limits);
        const row_bytes = candidate.key_len + candidate.name_len;
        const terminal = count <= limits.max_rows and index + 1 == count;
        const required = row_bytes + if (terminal_page or terminal) @as(usize, 0) else candidate.key_len;
        if (page.rows.items.len == limits.max_rows or required > limits.max_bytes -| used) {
            if (page.rows.items.len == 0) return error.ResponseTooLarge;
            page.continuation = try a.dupe(u8, page.rows.items[page.rows.items.len - 1].key);
            try check(limits);
            return page;
        }
        const key = try a.dupe(u8, candidate.address());
        errdefer a.free(key);
        const name = try a.dupe(u8, candidate.name[0..candidate.name_len]);
        errdefer a.free(name);
        try page.rows.append(.{ .key = key, .collection = name, .schema_present = candidate.schema_present, .documents_present = candidate.documents_present });
        used += row_bytes;
    }
    page.complete = true;
    try check(limits);
    return page;
}
pub fn relationPage(a: std.mem.Allocator, snapshot: *const state.Snapshot, request: Request, limits: Limits) !RelationPage {
    try admit(snapshot, request, limits);
    if (request.after_key) |after| {
        if (!std.mem.startsWith(u8, after, relations.namespace)) return error.InvalidContinuation;
        const canonical = relations.key(a, after[relations.namespace.len..]) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => return error.InvalidContinuation,
        };
        defer a.free(canonical);
        if (!std.mem.eql(u8, canonical, after)) return error.InvalidContinuation;
    }
    var page: RelationPage = .{ .rows = .init(a) };
    errdefer page.deinit();
    const bytes = try a.alloc(u8, 512 * 1024);
    defer a.free(bytes);
    var scratch = std.heap.FixedBufferAllocator.init(bytes[0 .. 384 * 1024]);
    var endpoints = std.heap.FixedBufferAllocator.init(bytes[384 * 1024 ..]);
    var iterator = snapshot.data.iteratorFrom(request.after_key orelse relations.namespace);
    defer iterator.deinit();
    var used: usize = 0;
    while (iterator.next()) |entry| {
        if (!std.mem.startsWith(u8, entry.key, relations.namespace)) break;
        try visit(&page.visited, limits);
        if (request.after_key) |after| if (std.mem.eql(u8, after, entry.key)) continue;
        scratch.reset();
        _ = try relations.auditRecord(snapshot, entry.key, entry.value, scratch.allocator(), &endpoints);
        if (entry.key.len > limits.max_bytes or entry.value.len > limits.max_bytes -| entry.key.len) return error.ResponseTooLarge;
        const value = document.parseBody(scratch.allocator(), entry.value) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => return error.InvalidRelationRecord,
        };
        const properties = value.object.get("properties") orelse return error.InvalidRelationRecord;
        if (properties != .object) return error.InvalidRelationRecord;
        const row_bytes = entry.key.len + entry.value.len;
        // Admit raw row bytes first. Only a proven partial page needs a
        // continuation; trim trailing owned rows if its key cannot also fit.
        if (page.rows.items.len == limits.max_rows or row_bytes > limits.max_bytes -| used) {
            while (page.rows.items.len != 0) {
                const last = page.rows.items[page.rows.items.len - 1];
                if (last.key.len <= limits.max_bytes -| used) break;
                used -= last.key.len + last.encoded.len;
                _ = page.rows.pop();
                a.free(last.key);
                a.free(last.encoded);
            }
            if (page.rows.items.len == 0) return error.ResponseTooLarge;
            page.continuation = try a.dupe(u8, page.rows.items[page.rows.items.len - 1].key);
            try check(limits);
            return page;
        }
        const key = try a.dupe(u8, entry.key);
        errdefer a.free(key);
        const encoded = try a.dupe(u8, entry.value);
        errdefer a.free(encoded);
        try page.rows.append(.{ .key = key, .encoded = encoded });
        used += row_bytes;
    }
    page.complete = true;
    try check(limits);
    return page;
}
