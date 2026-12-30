const std = @import("std");
const rural = @import("rural");
const state = rural.state_engine;
fn request(engine: *state.Engine, epoch: u64, id: state.RequestId, command: state.Command) state.Request {
    return .{ .receipt_epoch = epoch, .context = engine.currentContext(), .request_id = id,
        .request_hash = state.Engine.hashCommand(command), .command = command };
}
fn apply(engine: *state.Engine, req: state.Request) !state.Receipt {
    var prepared = try engine.prepare(req); defer prepared.deinit();
    return engine.commit(&prepared);
}
test "protected initialized profile anchor survives receipt retirement and logical checkpoint" {
    var engine = try state.Engine.init(std.testing.allocator, .{ .max_receipts = 8, .max_branches = 4 });
    defer engine.deinit();
    const store = [_]u8{7} ** 16;
    _ = try apply(&engine, request(&engine, 1, state.profile_fork_id, state.profile_fork_command));
    const rotate = state.Command{ .rotate_receipts = .{ .expected_active = 1, .new_floor = 1 } };
    try std.testing.expectError(error.InitializationIncomplete, engine.prepare(request(&engine, 1, [_]u8{3} ** 16, rotate)));
    _ = try apply(&engine, request(&engine, 1, state.profile_init_id, .{ .complete_profile = store }));
    try engine.validateProfileAnchor(store);
    for ([_]state.Mutation{ .{ .put = .{ .key = state.profile_anchor_key, .value = "forged" } },
        .{ .create = .{ .key = state.profile_anchor_key, .value = "forged" } }, .{ .delete = state.profile_anchor_key } }) |mutation| {
        try std.testing.expectError(error.ProtectedMetadata, engine.prepare(request(&engine, 1, [_]u8{9} ** 16,
            .{ .batch = .{ .branch_id = 2, .expected_head = 2, .mutations = &.{mutation} } })));
    }
    for ([_]u64{ 1, 1, 2 }, 0..) |floor, i| {
        const epoch = engine.receipt_epochs.active;
        _ = try apply(&engine, request(&engine, epoch, [_]u8{@intCast(20 + i)} ** 16,
            .{ .rotate_receipts = .{ .expected_active = epoch, .new_floor = floor } }));
    }
    try std.testing.expectError(error.ReceiptExpired, engine.receipt(1, state.profile_init_id));
    try engine.validateProfileAnchor(store);
    try std.testing.expectError(error.InvalidProfileAnchor, engine.validateProfileAnchor([_]u8{8} ** 16));
    var image = try engine.exportCheckpoint(std.testing.allocator, 1024 * 1024); defer image.deinit();
    var imported = try state.Engine.importCheckpoint(std.testing.allocator, engine.limits, &image.image, rural.checkpoint_image.default_max_bytes);
    defer imported.deinit();
    try imported.validateProfileAnchor(store);
    try std.testing.expectEqual(@as(u64, 2), (try imported.branchInfo(2)).head);
}
