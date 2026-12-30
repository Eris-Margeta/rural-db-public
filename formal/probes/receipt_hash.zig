//! Regression witness: an optional all-zero logical hash must retain presence.
//! This isolated pure-state probe does not exercise journal durability.
const std = @import("std");
const state = @import("rural").state_engine;

test "formal receipt preserves present zero logical hash and permits replay" {
    var engine = try state.Engine.init(std.testing.allocator, .{});
    defer engine.deinit();
    const zero_hash = [_]u8{0} ** 32;
    const mutations = [_]state.Mutation{.{ .create = .{ .key = "formal-record", .value = "value" } }};
    const command: state.Command = .{ .batch = .{
        .branch_id = state.main_branch,
        .expected_head = 0,
        .mutations = &mutations,
    } };
    const request: state.Request = .{
        .receipt_epoch = engine.receipt_epochs.active,
        .context = engine.currentContext(),
        .request_id = [_]u8{1} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .logical_request_hash = zero_hash,
        .command = command,
    };
    var prepared = try engine.prepare(request);
    defer prepared.deinit();
    const committed = try engine.commit(&prepared);
    try std.testing.expectEqualDeep(@as(?state.Hash, zero_hash), committed.logical_request_hash);
    const stored = try engine.receipt(request.receipt_epoch, request.request_id);
    try std.testing.expectEqualDeep(@as(?state.Receipt, committed), stored);

    var absent = request;
    absent.logical_request_hash = null;
    try std.testing.expectError(error.IdempotencyConflict, engine.prepare(absent));

    var retry = try engine.prepare(request);
    defer retry.deinit();
    try std.testing.expect(retry.isReplay());
    try std.testing.expectEqualDeep(committed, retry.receipt());
    try std.testing.expectEqualDeep(committed, try engine.commit(&retry));
    try std.testing.expectEqual(committed.sequence, engine.sequence);
    try std.testing.expectEqual(committed.head, try engine.branchHead(state.main_branch));
    try std.testing.expectEqual(@as(usize, 1), engine.receiptCount());
}
