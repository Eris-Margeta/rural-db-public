const std = @import("std");
const rural = @import("rural");
const epochs = rural.receipt_epochs;

fn retainedReceipt(sequence: u64, branch: u64, kind: rural.checkpoint_image.Kind) rural.checkpoint_image.Receipt {
    var id: [16]u8 = .{0} ** 16;
    id[0] = @intCast(sequence);
    return .{ .receipt_epoch = 2, .sequence = sequence, .branch_id = branch,
        .head = if (branch == 0) 0 else sequence, .kind = kind,
        .request_id = id,
        .request_hash = .{7} ** 32, .logical_request_hash = null };
}

test "retained checkpoint suffix binds terminal heads deletion and fork parent" {
    const image = rural.checkpoint_image;
    const engine = rural.state_engine.Engine;
    var branches = [_]image.Branch{.{ .id = 1, .parent_id = null, .base_head = 0,
        .created_sequence = 0, .head = 3, .deleted = false, .records = &.{} }};
    var receipts = [_]image.Receipt{ retainedReceipt(2, 0, .advance_versions), retainedReceipt(3, 1, .batch), retainedReceipt(4, 0, .advance_versions) };
    var fixture: image.Image = .{ .receipt_epochs = .{ .active = 2, .floor = 2, .max_sealed = 2 },
        .receipt_sequence_floor = 2, .sequence = 4, .context = .{ .authorization_epoch = 3, .catalog_version = 1 },
        .branches = &branches, .receipts = &receipts };
    var accepted = try engine.importCheckpoint(std.testing.allocator, .{}, &fixture, 65536);
    accepted.deinit();
    branches[0].head = 4; // A later control cannot manufacture a branch write.
    try std.testing.expectError(error.InvalidCheckpoint, engine.importCheckpoint(std.testing.allocator, .{}, &fixture, 65536));
    branches[0].head = 3; branches[0].deleted = true;
    try std.testing.expectError(error.InvalidCheckpoint, engine.importCheckpoint(std.testing.allocator, .{}, &fixture, 65536));
    branches[0].deleted = false;
    receipts[0] = retainedReceipt(2, 1, .drop);
    try std.testing.expectError(error.InvalidCheckpoint, engine.importCheckpoint(std.testing.allocator, .{}, &fixture, 65536));
    var fork_branches = [_]image.Branch{
        .{ .id = 1, .parent_id = null, .base_head = 0, .created_sequence = 0, .head = 2, .deleted = false, .records = &.{} },
        .{ .id = 2, .parent_id = 1, .base_head = 2, .created_sequence = 3, .head = 3, .deleted = false, .records = &.{} },
    };
    const fork_receipts = [_]image.Receipt{ retainedReceipt(2, 1, .batch), retainedReceipt(3, 2, .fork) };
    fixture.sequence = 3; fixture.receipts = &fork_receipts;
    fixture.branches = &fork_branches;
    var forked = try engine.importCheckpoint(std.testing.allocator, .{}, &fixture, 65536);
    forked.deinit();
    fork_branches[1].base_head = 1;
    try std.testing.expectError(error.InvalidCheckpoint, engine.importCheckpoint(std.testing.allocator, .{}, &fixture, 65536));
    fork_branches[1].base_head = 3;
    try std.testing.expectError(error.InvalidCheckpoint, engine.importCheckpoint(std.testing.allocator, .{}, &fixture, 65536));
}

// Independent literal expectations; these are admission/control policy tests,
// not substitutes for actual transport, durable publication or reopen tests.
test "receipt identity refuses retired and future epochs before lookup" {
    const state: epochs.State = .{ .active = 4, .floor = 2, .max_sealed = 2 };
    try std.testing.expectError(error.ReceiptExpired, epochs.admit(state, 1, .matching, true));
    try std.testing.expectError(error.ReceiptExpired, epochs.admit(state, 1, .conflict, false));
    try std.testing.expectError(error.FutureEpoch, epochs.admit(state, 5, .matching, true));
    try std.testing.expectError(error.FutureEpoch, epochs.admit(state, 5, .conflict, false));
    try std.testing.expectError(error.SealedEpoch, epochs.admit(state, 2, .absent, true));
    try std.testing.expectEqual(epochs.Admission.replay, try epochs.admit(state, 2, .matching, false));
    try std.testing.expectError(error.RequestConflict, epochs.admit(state, 2, .conflict, true));
    try std.testing.expectError(error.SealedEpoch, epochs.admit(state, 3, .absent, false));
}

test "full active capacity preserves exact retry and conflict outcomes" {
    const state: epochs.State = .{ .active = 1, .floor = 1, .max_sealed = 2 };
    try std.testing.expectEqual(epochs.Admission.new_identity, try epochs.admit(state, 1, .absent, true));
    try std.testing.expectError(error.ReceiptCapacity, epochs.admit(state, 1, .absent, false));
    try std.testing.expectEqual(epochs.Admission.replay, try epochs.admit(state, 1, .matching, false));
    try std.testing.expectError(error.RequestConflict, epochs.admit(state, 1, .conflict, false));
    try std.testing.expectError(error.ReceiptExpired, epochs.admit(state, 0, .absent, true));
}

test "bounded rotations refuse busy retirement and never mutate the input" {
    const first: epochs.State = .{ .active = 1, .floor = 1, .max_sealed = 2 };
    // The rotation's own admission epoch must remain replayable after a lost ack.
    try std.testing.expectError(error.InvalidState, epochs.prepareRotate(first, 1, 2, false));
    const second = try epochs.prepareRotate(first, 1, 1, false);
    try std.testing.expectEqual(@as(u64, 2), second.active);
    try std.testing.expectEqual(@as(u64, 1), second.floor);
    const third = try epochs.prepareRotate(second, 2, 1, false);
    try std.testing.expectEqual(@as(u64, 3), third.active);
    try std.testing.expectEqual(@as(u64, 1), third.floor);
    try std.testing.expectError(error.InvalidState, epochs.prepareRotate(third, 3, 1, false));
    try std.testing.expectError(error.PinsBusy, epochs.prepareRotate(third, 3, 2, true));
    const fourth = try epochs.prepareRotate(third, 3, 2, false);
    try std.testing.expectEqual(@as(u64, 4), fourth.active);
    try std.testing.expectEqual(@as(u64, 2), fourth.floor);
    try std.testing.expectEqual(@as(u8, 2), fourth.max_sealed);
    try std.testing.expectEqual(@as(u64, 3), third.active);
    try std.testing.expectEqual(@as(u64, 1), third.floor);
    try std.testing.expectError(error.WrongEpoch, epochs.prepareRotate(third, 2, 2, true));
    try std.testing.expectError(error.InvalidState, epochs.prepareRotate(fourth, 4, 1, false));
    try std.testing.expectError(error.InvalidState, epochs.prepareRotate(fourth, 4, 6, false));
}

test "malformed state and exhaustion refuse before lookup or pin decisions" {
    const zero: epochs.State = .{ .active = 0, .floor = 0, .max_sealed = 2 };
    try std.testing.expectError(error.InvalidState, epochs.admit(zero, 0, .matching, true));
    const no_window: epochs.State = .{ .active = 1, .floor = 1, .max_sealed = 0 };
    try std.testing.expectError(error.InvalidState, epochs.admit(no_window, 1, .matching, true));
    const invalid: epochs.State = .{ .active = 1, .floor = 2, .max_sealed = 2 };
    try std.testing.expectError(error.InvalidState, epochs.admit(invalid, 0, .matching, true));
    try std.testing.expectError(error.InvalidState, epochs.prepareRotate(invalid, 99, 2, true));
    const oversized: epochs.State = .{ .active = 4, .floor = 1, .max_sealed = 2 };
    try std.testing.expectError(error.InvalidState, epochs.admit(oversized, 4, .matching, true));
    const exhausted: epochs.State = .{ .active = 18446744073709551615, .floor = 18446744073709551613, .max_sealed = 2 };
    try std.testing.expectEqual(epochs.Admission.replay, try epochs.admit(exhausted, 18446744073709551615, .matching, false));
    try std.testing.expectError(error.EpochExhausted, epochs.prepareRotate(exhausted, 18446744073709551615, 18446744073709551614, true));
    try std.testing.expectError(error.WrongEpoch, epochs.prepareRotate(exhausted, 1, 18446744073709551614, false));
}
