//! Independent finite arithmetic/trace oracle; imports no work implementation.
const std = @import("std");
pub const chunk_sums = [_]i64{ 136, 392, 648, 904 };
pub const vector_sum: i64 = 2080;
pub const quote: i64 = 100;
pub const vector_digest = "b3d572cc1ff53cf154d43afb083eded4e50b1c2c146e670c5c5410b236b8997c"; // Python hashlib/struct over literal format, not the engine codec.
pub fn values() [64]i64 {
    var out: [64]i64 = undefined;
    for (&out, 0..) |*value, index| value.* = @intCast(index + 1);
    return out;
}
/// Wider accumulator with prefix checks, independent of work_types.checkedSum.
pub fn sum(input: []const i64) error{Overflow}!i64 {
    var value: i128 = 0;
    for (input) |next| {
        value += next;
        if (value < std.math.minInt(i64) or value > std.math.maxInt(i64)) return error.Overflow;
    }
    return @intCast(value);
}
pub const Status = enum { absent, queued, leased, unknown, accepted, cancelled };
pub const Event = union(enum) { admit, lease: usize, unknown: usize, accept: usize, cancel: usize };
pub const Model = struct {
    status: [4]Status = .{.absent} ** 4,
    pool: i64 = 10000,
    provider: i64 = 0,
    held: i64 = 0,
    postings: usize = 0,
    pub fn apply(self: *Model, event: Event) error{InvalidTrace}!void {
        var next = self.*;
        switch (event) {
            .admit => {
                for (next.status) |s| if (s != .absent) return error.InvalidTrace;
                next.status = .{.queued} ** 4;
                next.held = 400;
            },
            .lease => |i| {
                if (i >= 4 or next.status[i] != .queued) return error.InvalidTrace;
                next.status[i] = .leased;
            },
            .unknown => |i| {
                if (i >= 4 or next.status[i] != .leased) return error.InvalidTrace;
                next.status[i] = .unknown;
            },
            .accept => |i| {
                if (i >= 4) return error.InvalidTrace;
                if (next.status[i] == .accepted) return; // Same immutable claim only; fixture compares it separately.
                if (next.status[i] != .leased and next.status[i] != .unknown) return error.InvalidTrace;
                next.status[i] = .accepted;
                next.pool -= 100;
                next.provider += 100;
                next.held -= 100;
                next.postings += 1;
            },
            .cancel => |i| {
                if (i >= 4 or next.status[i] != .queued) return error.InvalidTrace;
                next.status[i] = .cancelled;
                next.held -= 100;
            },
        }
        if (next.pool + next.provider != 10000 or next.held < 0 or next.held > next.pool) return error.InvalidTrace;
        self.* = next;
    }
};

test "independent work reference literal arithmetic and finite mixed trace" {
    const v = values();
    try std.testing.expectEqual(vector_sum, try sum(&v));
    for (chunk_sums, 0..) |expected, i| try std.testing.expectEqual(expected, try sum(v[i*16..][0..16]));
    try std.testing.expectError(error.Overflow, sum(&.{ std.math.maxInt(i64), 1, -1 }));
    var m: Model = .{};
    try m.apply(.admit);
    try m.apply(.{ .lease = 0 });
    try m.apply(.{ .accept = 0 });
    try m.apply(.{ .accept = 0 });
    try m.apply(.{ .lease = 1 });
    try m.apply(.{ .unknown = 1 });
    try m.apply(.{ .cancel = 2 });
    try m.apply(.{ .lease = 3 });
    try m.apply(.{ .unknown = 3 });
    try std.testing.expectEqual(@as(i64, 9900), m.pool);
    try std.testing.expectEqual(@as(i64, 100), m.provider);
    try std.testing.expectEqual(@as(i64, 200), m.held);
    try std.testing.expectEqual(@as(usize, 1), m.postings);
    try std.testing.expectError(error.InvalidTrace, m.apply(.{ .cancel = 1 }));
}

pub const chunk_digests = [_][]const u8{
    "7f9c8865bc9bde758a04daea40fb489730c4e91dc4de87f2fc0ad8db1be759b0",
    "0f05e9bab007fe5b31a19fffde60dd4c9537b519522ee4b2d7ac7129c023dc0c",
    "09e4ade47fa0af30b294d312d053909df0a62b95e4f212be0b4c5103a71683c7",
    "bd5436ed48f991040dac107edc99cc22991251e9d0ac8de5a70877f3fbe64088",
};
