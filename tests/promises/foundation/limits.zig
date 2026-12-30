const std = @import("std");
const cell = @import("cell");
const t = std.testing;
const c = @cImport({
    @cInclude("rural_grove.h");
});
// Test-only engine access observes exact catalog bytes; production only calls the getter.
fn catalog(owner: *cell.Cell) ![]u8 {
    var found: i32 = 0;
    var hash: cell.Hash = undefined;
    const key = "cell/v1/catalog";
    try t.expectEqual(@as(i32, 0), c.rural_grove_get_key(@ptrCast(owner.fixtureState().engine), key.ptr, key.len, &found, &hash));
    try t.expectEqual(@as(i32, 1), found);
    var bytes: c.rural_grove_buf = .{ .ptr = null, .len = 0 };
    try t.expectEqual(@as(i32, 0), c.rural_grove_arena_get(@ptrCast(owner.fixtureState().engine), &hash, 1, 0, 0, &bytes));
    defer c.rural_grove_buf_free(bytes);
    return t.allocator.dupe(u8, bytes.ptr[0..bytes.len]);
}
pub const catalogBytes = catalog;
test "effective limits all eleven nondefault fields immutable across reopen and queries" {
    const limits: cell.Limits = .{ .key_bytes = 123, .value_bytes = 12345, .branch_bytes = 79, .mutations = 37, .map_entries = 733, .receipts = 821, .branches = 23, .snapshots = 7, .output_bytes = 234567, .receipt_bytes = 345678, .scan_work = 911 };
    var owner = try cell.Cell.open(t.allocator, "limits-store", "limits", limits);
    var req: cell.Request = .{ .branch = "limits", .principal = @splat(1), .epoch = 1, .id = @splat(1), .expected = null, .operation = .{ .bootstrap = null }, .intent_hash = undefined };
    req.intent_hash = try cell.intentHash(t.allocator, owner.identity(), req, &.{});
    var result = try owner.commit(req, &.{});
    defer result.deinit();
    try t.expect(result == .committed or result == .replay);
    var first = try owner.snapshot("limits");
    const descriptor = first.descriptor;
    const sequence = first.sequence;
    try first.release();
    const original = try catalog(&owner);
    defer t.allocator.free(original);
    for (0..2) |pass| {
        var copy = owner.effectiveLimits();
        inline for (std.meta.fields(cell.Limits)) |field| {
            try t.expectEqual(@field(limits, field.name), @field(copy, field.name));
            @field(copy, field.name) = 1;
        }
        for (0..32) |_| {
            const actual = owner.effectiveLimits();
            inline for (std.meta.fields(cell.Limits)) |field| try t.expectEqual(@field(limits, field.name), @field(actual, field.name));
        }
        const after = try catalog(&owner);
        defer t.allocator.free(after);
        try t.expectEqualSlices(u8, original, after);
        var now = try owner.snapshot("limits");
        try t.expectEqual(descriptor, now.descriptor);
        try t.expectEqual(sequence, now.sequence);
        try now.release();
        try owner.close();
        if (pass == 0) owner = try cell.Cell.open(t.allocator, "limits-store", "limits", limits);
    }
}
