const std = @import("std");
const state = @import("rural").state_engine;

fn request(engine: *const state.Engine, epoch: u64, id: u8, command: state.Command) state.Request {
    return .{ .receipt_epoch = epoch, .context = engine.currentContext(), .request_id = [_]u8{id} ** 16,
        .request_hash = state.Engine.hashCommand(command), .command = command };
}
fn apply(engine: *state.Engine, req: state.Request) !state.Receipt {
    var staged = try engine.prepare(req);
    defer staged.deinit();
    return try engine.commit(&staged);
}
fn rotate(engine: *state.Engine, id: u8, floor: u64) state.Request {
    return request(engine, engine.receipt_epochs.active, id, .{ .rotate_receipts = .{
        .expected_active = engine.receipt_epochs.active, .new_floor = floor,
    } });
}

test "actual retained kernel rotates at data capacity and permanently refuses retired identities" {
    var engine = try state.Engine.init(std.testing.allocator, .{ .max_receipts = 2 });
    defer engine.deinit();
    const first = request(&engine, 1, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0,
        .mutations = &.{.{ .put = .{ .key = "Q", .value = "7" } }} } });
    _ = try apply(&engine, first);
    _ = try apply(&engine, request(&engine, 1, 2, .{ .batch = .{ .branch_id = 1, .expected_head = 1,
        .mutations = &.{.{ .put = .{ .key = "other", .value = "literal" } }} } }));
    var pin = try engine.snapshot(1);
    try std.testing.expectError(error.PinsBusy, engine.prepare(rotate(&engine, 3, 1)));
    try std.testing.expectEqual(@as(u64, 2), engine.lastSequence());
    pin.deinit();
    _ = try apply(&engine, rotate(&engine, 3, 1));
    const replay = try apply(&engine, first);
    try std.testing.expectEqual(@as(u64, 1), replay.sequence);
    try std.testing.expectError(error.SealedEpoch, engine.prepare(request(&engine, 1, 9, .{ .batch = .{
        .branch_id = 1, .expected_head = 2, .mutations = &.{.{ .put = .{ .key = "Q", .value = "99" } }},
    } })));
    _ = try apply(&engine, rotate(&engine, 4, 1));
    _ = try apply(&engine, rotate(&engine, 5, 2));
    try std.testing.expectEqual(@as(u64, 4), engine.receipt_epochs.active);
    try std.testing.expectEqual(@as(u64, 2), engine.receipt_epochs.floor);
    try std.testing.expectEqual(@as(u64, 4), engine.receipt_sequence_floor);
    try std.testing.expectEqual(@as(usize, 2), engine.receiptCount());
    try std.testing.expectError(error.ReceiptExpired, engine.prepare(first));
    var current = try engine.snapshot(1);
    defer current.deinit();
    try std.testing.expectEqualStrings("7", current.data.get("Q").?);
    try std.testing.expectEqual(@as(u64, 5), engine.lastSequence());
}
