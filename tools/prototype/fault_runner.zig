//! Deterministic mutation schedules for qualification tests.
//!
//! The runner deliberately has no storage dependency: a test supplies the
//! parser or protocol boundary under examination and retains the failing seed.
const std = @import("std");

pub const Seed = u64;

pub const Mutation = struct {
    seed: Seed,
    byte_index: usize,
    replacement: u8,
};

pub fn next(seed: *Seed, input_len: usize) Mutation {
    seed.* = seed.* *% 6364136223846793005 +% 1442695040888963407;
    return .{
        .seed = seed.*,
        .byte_index = if (input_len == 0) 0 else @as(usize, @intCast(seed.* % input_len)),
        .replacement = @as(u8, @truncate(seed.* >> 32)),
    };
}

pub fn mutate(out: []u8, input: []const u8, mutation: Mutation) void {
    std.debug.assert(out.len == input.len);
    @memcpy(out, input);
    if (out.len != 0) out[mutation.byte_index] = mutation.replacement;
}

test "fixed seed produces a bounded repeatable mutation schedule" {
    var seed: Seed = 0x25;
    const first = next(&seed, 9);
    const second = next(&seed, 9);
    try std.testing.expect(first.byte_index < 9);
    try std.testing.expect(second.byte_index < 9);
    try std.testing.expect(first.seed != second.seed);
    var bytes: [3]u8 = undefined;
    mutate(&bytes, "abc", .{ .seed = first.seed, .byte_index = 1, .replacement = 'X' });
    try std.testing.expectEqualStrings("aXc", &bytes);
}
