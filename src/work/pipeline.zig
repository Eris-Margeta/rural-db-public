//! Pure owner-local quantity consumer. Caller authenticates source read and
//! target write independently; this module grants no rights and commits nothing.
const std = @import("std");
const state = @import("../engine/state.zig");
const document = @import("../model/document.zig");
const schema = @import("../model/schema.zig");
const wire = @import("../product/wire.zig");
pub const operator = "owner_sum_i64/1";
pub const max_sources: usize = 32;
pub const max_bytes: usize = 65536;
pub const Selector = struct { collection: []const u8, id: []const u8, expected_revision: u64, field: []const u8 };
pub const Limits = struct { max_sources: usize = 32, max_input_bytes: usize = max_bytes, max_output_bytes: usize = max_bytes };
pub const Summary = struct {
    allocator: std.mem.Allocator,
    value: i64,
    input_digest: state.Hash,
    body_json: []u8,
    pub fn deinit(self: *Summary) void {
        self.allocator.free(self.body_json);
        self.* = undefined;
    }
};
pub const summary_schema: schema.Definition = .{ .id = "owner_quantity_summary", .version = 1, .fields = &.{
    .{ .name = "operator", .primitive = .string, .required = true, .max_len = 32 },
    .{ .name = "value", .primitive = .integer, .required = true },
    .{ .name = "source_branch", .primitive = .string, .required = true, .max_len = 20 },
    .{ .name = "source_head", .primitive = .string, .required = true, .max_len = 20 },
    .{ .name = "sources", .primitive = .array, .required = true, .max_len = 32 },
    .{ .name = "input_digest", .primitive = .string, .required = true, .max_len = 64 },
} };
fn integer(hash: *std.crypto.hash.sha2.Sha256, n: u64) void {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, n, .little);
    hash.update(&bytes);
}
fn framed(hash: *std.crypto.hash.sha2.Sha256, bytes: []const u8) void {
    integer(hash, bytes.len);
    hash.update(bytes);
}
fn validateSelectors(selectors: []const Selector, ceiling: usize) !void {
    if (selectors.len == 0 or selectors.len > @min(max_sources, ceiling)) return error.InputLimit;
    for (selectors, 0..) |selector, i| {
        try document.validateAddress(selector.collection, selector.id);
        try wire.validateIdentifier(selector.field);
        if (selector.expected_revision == 0) return error.RevisionConflict;
        for (selectors[0..i]) |prior| if (std.mem.eql(u8, prior.collection, selector.collection) and std.mem.eql(u8, prior.id, selector.id) and std.mem.eql(u8, prior.field, selector.field)) return error.DuplicateSelector;
    }
}
const Source = struct { collection: []const u8, id: []const u8, revision: []const u8, field: []const u8, document_digest: []const u8 };
/// Borrows one retained root only for this call. Output owns one byte slice;
/// input digest binds ordered selectors, observed revisions and exact envelopes.
pub fn compute(allocator: std.mem.Allocator, snapshot: *const state.Snapshot, selectors: []const Selector, limits: Limits) !Summary {
    if (snapshot.branch_id != 1) return error.ForbiddenBranch;
    try validateSelectors(selectors, limits.max_sources);
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    var sources: [max_sources]Source = undefined;
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    framed(&hash, "rural.owner-local.inputs/1");
    framed(&hash, operator);
    integer(&hash, snapshot.branch_id);
    integer(&hash, snapshot.head);
    integer(&hash, selectors.len);
    var total: i64 = 0;
    var input_bytes: usize = 0;
    for (selectors, 0..) |selector, i| {
        const key = try document.key(scratch, selector.collection, selector.id);
        const bytes = snapshot.get(key) orelse return error.NotFound;
        input_bytes = std.math.add(usize, input_bytes, bytes.len) catch return error.InputLimit;
        if (input_bytes > @min(max_bytes, limits.max_input_bytes)) return error.InputLimit;
        var row_arena = std.heap.ArenaAllocator.init(allocator);
        defer row_arena.deinit();
        const decoded = try document.decode(row_arena.allocator(), bytes);
        if (!document.matchesAddress(decoded.header, selector.collection, selector.id)) return error.DocumentIdentityMismatch;
        if (decoded.header.deleted) return error.NotFound;
        if (decoded.header.revision != selector.expected_revision) return error.RevisionConflict;
        const raw = decoded.body.object.get(selector.field) orelse return error.MissingRequired;
        const value = try schema.integerValue(raw);
        total = std.math.add(i64, total, value) catch return error.Overflow;
        var digest: state.Hash = undefined;
        std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
        framed(&hash, selector.collection);
        framed(&hash, selector.id);
        integer(&hash, selector.expected_revision);
        framed(&hash, selector.field);
        framed(&hash, &digest);
        integer(&hash, @bitCast(value));
        sources[i] = .{ .collection = selector.collection, .id = selector.id, .revision = try std.fmt.allocPrint(scratch, "{d}", .{selector.expected_revision}), .field = selector.field, .document_digest = try scratch.dupe(u8, &std.fmt.bytesToHex(digest, .lower)) };
    }
    const digest = hash.finalResult();
    const body = try std.json.Stringify.valueAlloc(allocator, .{ .operator = operator, .value = total, .source_branch = "1", .source_head = try std.fmt.allocPrint(scratch, "{d}", .{snapshot.head}), .sources = sources[0..selectors.len], .input_digest = &std.fmt.bytesToHex(digest, .lower) }, .{});
    errdefer allocator.free(body);
    if (body.len > @min(max_bytes, limits.max_output_bytes)) return error.OutputLimit;
    if ((std.math.add(usize, input_bytes, body.len) catch return error.OutputLimit) > max_bytes) return error.OutputLimit;
    return .{ .allocator = allocator, .value = total, .input_digest = digest, .body_json = body };
}
