//! Private standalone immutable coordinate owner; caller binding/capacity custody is trusted.
//! Single-thread owned borrows only. No Database authority, IO or graph construction.
const std = @import("std");
const v = @import("vector_search.zig");
const codec = @import("hnsw_counted_codec.zig");
pub const peak_max: usize = 16 * 1024 * 1024;
pub const calls_max: u64 = 2 * 35545088 + 4096;
pub const bytes_max: u64 = calls_max * 256 * 4;
pub const Error = error{ InvalidInput, InvalidBinding, InvalidLimits, BudgetExceeded, Overflow, OutOfMemory, Busy, Closed, InvalidBorrow, ReadBudget, ZeroNorm, DeniedCoordinateRead };
pub const Limits = struct { total_peak_limit: usize = peak_max, read_calls: u64 = calls_max, read_bytes: u64 = bytes_max };
pub const ReadLimit = struct { calls: u64, bytes: u64 };
pub const Quote = struct { total: usize, payload: usize, caller: usize, sort_bytes: usize, control: usize, alignment: usize };
pub const Record = struct { id: []const u8, revision: u64 };
fn add(a: usize, b: usize) Error!usize {
    return std.math.add(usize, a, b) catch error.Overflow;
}
fn mul(a: usize, b: usize) Error!usize {
    return std.math.mul(usize, a, b) catch error.Overflow;
}
fn validate(cs: []const v.Candidate, dimension: usize) Error!usize {
    if (cs.len == 0 or cs.len > 4096 or dimension == 0 or dimension > 256) return error.InvalidInput;
    var ids: usize = 0;
    for (cs, 0..) |c, i| {
        if (c.id.len == 0 or c.id.len > 160 or !std.unicode.utf8ValidateSlice(c.id) or c.revision == 0 or c.coordinates.len != dimension) return error.InvalidInput;
        for (c.coordinates) |x| if (!std.math.isFinite(x)) return error.InvalidInput;
        for (cs[0..i]) |prior| if (std.mem.eql(u8, prior.id, c.id)) return error.InvalidInput;
        ids = try add(ids, c.id.len);
    }
    return ids;
}
pub fn quote(cs: []const v.Candidate, dimension: usize, caller_retained_bytes: usize) Error!Quote {
    const ids = try validate(cs, dimension);
    const coords = try mul(try mul(cs.len, dimension), 4);
    const input = try add(try add(try mul(cs.len, @sizeOf(v.Candidate)), ids), coords);
    if (caller_retained_bytes < input) return error.InvalidInput;
    const offsets = try mul(try add(cs.len, 1), 4);
    const revisions = try mul(cs.len, 8);
    const payload = try add(try add(coords, ids), try add(offsets, revisions));
    const sort_bytes = try mul(cs.len, 2);
    const control = @sizeOf(Snapshot) + @sizeOf(Borrow);
    const alignment = (@alignOf(f32) - 1) + (@alignOf(u8) - 1) + (@alignOf(u32) - 1) + (@alignOf(u64) - 1) + (@alignOf(u16) - 1) + (@alignOf(Snapshot) - 1) + (@alignOf(Borrow) - 1);
    return .{ .total = try add(try add(try add(payload, sort_bytes), control + alignment), caller_retained_bytes), .payload = payload, .caller = caller_retained_bytes, .sort_bytes = sort_bytes, .control = control, .alignment = alignment };
}
fn bindingEqual(a: v.Binding, b: v.Binding) bool {
    return std.meta.eql(a, b);
}
pub const Snapshot = struct {
    allocator: std.mem.Allocator,
    binding: v.Binding,
    filter: [32]u8,
    coordinates: []f32,
    ids: []u8,
    offsets: []u32,
    revisions: []u64,
    admitted_peak: usize,
    read_ceiling: ReadLimit,
    calls: u64 = 0,
    copied_bytes: u64 = 0,
    borrows: usize = 0,
    closed: bool = false,
    allowed_reads: u64 = 0,
    denied_reads: u64 = 0,
    query_allowed: []bool = &.{},
    protected: bool = false,
    pub fn acquire(self: *Snapshot) Error!Borrow {
        if (self.closed) return error.Closed;
        if (self.borrows != 0) return error.Busy; // Quote admits one active Borrow control.
        self.borrows = std.math.add(usize, self.borrows, 1) catch return error.Overflow;
        return .{ .owner = self };
    }
    pub fn close(self: *Snapshot) Error!void {
        if (self.closed) return error.Closed;
        if (self.borrows != 0) return error.Busy;
        self.allocator.free(self.coordinates);
        self.allocator.free(self.ids);
        self.allocator.free(self.offsets);
        self.allocator.free(self.revisions);
        if (self.query_allowed.len != 0) self.allocator.free(self.query_allowed);
        self.closed = true;
    }
};
pub const Borrow = struct {
    owner: *Snapshot,
    released: bool = false,
    pub fn release(self: *Borrow) Error!void {
        if (self.released or self.owner.closed or self.owner.borrows == 0) return error.InvalidBorrow;
        self.owner.borrows -= 1;
        self.released = true;
    }
    pub fn getInto(self: *Borrow, expected: v.Binding, index: usize, out: []f32, limit: ReadLimit) Error!Record {
        const s = self.owner;
        if (self.released or s.closed) return error.InvalidBorrow;
        if (!bindingEqual(expected, s.binding)) return error.InvalidBinding;
        if (index >= s.revisions.len or out.len != s.binding.dimension) return error.InvalidInput;
        if (limit.calls > s.read_ceiling.calls or limit.bytes > s.read_ceiling.bytes) return error.InvalidLimits;
        if (s.protected and (index >= s.query_allowed.len or !s.query_allowed[index])) {
            const denied = std.math.add(u64, s.denied_reads, 1) catch return error.Overflow;
            s.denied_reads = denied;
            return error.DeniedCoordinateRead;
        }
        const next = std.math.add(u64, s.calls, 1) catch return error.Overflow;
        const bytes = std.math.add(u64, s.copied_bytes, @as(u64, @intCast(out.len)) * 4) catch return error.Overflow;
        const allowed = if (s.protected) (std.math.add(u64, s.allowed_reads, 1) catch return error.Overflow) else s.allowed_reads;
        if (next > limit.calls or bytes > limit.bytes) return error.ReadBudget;
        @memcpy(out, s.coordinates[index * out.len ..][0..out.len]);
        s.calls = next;
        s.copied_bytes = bytes;
        if (s.protected) s.allowed_reads = allowed;
        s.read_ceiling = limit;
        return .{ .id = s.ids[s.offsets[index]..s.offsets[index + 1]], .revision = s.revisions[index] };
    }
};
pub fn create(a: std.mem.Allocator, b: v.Binding, filter: [32]u8, cs: []const v.Candidate, caller_retained_bytes: usize, limits: Limits) Error!Snapshot {
    if (limits.total_peak_limit > peak_max or limits.read_calls > calls_max or limits.read_bytes > bytes_max) return error.InvalidLimits;
    _ = codec.encodeHeader(.{ .binding = b, .filter_digest = filter, .seed = 1, .node_count = @intCast(@min(cs.len, 4096)), .entry = 0, .max_level = 0 }) catch return error.InvalidBinding;
    const q = try quote(cs, b.dimension, caller_retained_bytes);
    if (q.total > limits.total_peak_limit) return error.BudgetExceeded;
    if (b.metric == .cosine) {
        for (cs) |cand| {
            var nonzero = false;
            for (cand.coordinates) |x| nonzero = nonzero or x != 0;
            if (!nonzero) return error.ZeroNorm;
        }
    }
    const coordinates = try a.alloc(f32, try mul(cs.len, b.dimension));
    errdefer a.free(coordinates);
    const ids = try a.alloc(u8, try validate(cs, b.dimension));
    errdefer a.free(ids);
    const offsets = try a.alloc(u32, cs.len + 1);
    errdefer a.free(offsets);
    const revisions = try a.alloc(u64, cs.len);
    errdefer a.free(revisions);
    const order = try a.alloc(u16, cs.len);
    defer a.free(order);
    for (order, 0..) |*index, i| index.* = @intCast(i);
    const less = struct {
        fn call(candidates: []const v.Candidate, x: u16, y: u16) bool {
            return std.mem.lessThan(u8, candidates[x].id, candidates[y].id);
        }
    }.call;
    std.mem.sort(u16, order, cs, less);
    var offset: usize = 0;
    offsets[0] = 0;
    for (order, 0..) |index, i| {
        const c = cs[index];
        @memcpy(ids[offset..][0..c.id.len], c.id);
        offset += c.id.len;
        offsets[i + 1] = @intCast(offset);
        revisions[i] = c.revision;
        @memcpy(coordinates[i * b.dimension ..][0..b.dimension], c.coordinates);
    }
    return .{ .allocator = a, .binding = b, .filter = filter, .coordinates = coordinates, .ids = ids, .offsets = offsets, .revisions = revisions, .admitted_peak = q.total, .read_ceiling = .{ .calls = limits.read_calls, .bytes = limits.read_bytes } };
}

test "validate invalid input" {
    const testing = std.testing;
    // Test cs.len == 0
    {
        const cs = &[_]v.Candidate{};
        try testing.expectError(error.InvalidInput, validate(cs, 1));
    }
    // Test cs.len > 4096
    {
        const cs = try std.heap.page_allocator.alloc(v.Candidate, 4097);
        defer std.heap.page_allocator.free(cs);
        try testing.expectError(error.InvalidInput, validate(cs, 1));
    }
    // Test dimension == 0
    {
        const cs = &[_]v.Candidate{.{ .id = "a", .revision = 1, .coordinates = &[_]f32{} }};
        try testing.expectError(error.InvalidInput, validate(cs, 0));
    }
    // Test dimension > 256
    {
        const coords = try std.heap.page_allocator.alloc(f32, 257);
        defer std.heap.page_allocator.free(coords);
        const cs = &[_]v.Candidate{.{ .id = "a", .revision = 1, .coordinates = coords }};
        try testing.expectError(error.InvalidInput, validate(cs, 257));
    }
}
