const std = @import("std");
const rural = @import("rural");
const live = rural.visual_live;
const sky = rural.visual_sky;
const economy = rural.visual_economy;
const ledger = rural.economy_ledger;
const intents = rural.economy_intent;

test "live polling coalesces, pauses hidden, rejects stale response and requires explicit resnapshot" {
    var state: live.State = .{};
    const first = state.beginPoll(0).?;
    try std.testing.expect(state.beginPoll(50) == null);
    state.setVisible(false);
    try std.testing.expect(!state.finish(first, true, false));
    state.requestRefresh();
    try std.testing.expect(state.beginPoll(200) == null);
    state.setVisible(true);
    const second = state.beginPoll(200).?;
    try std.testing.expect(!state.finish(first, false, false));
    try std.testing.expect(!state.finish(second, false, true));
    try std.testing.expect(state.resnapshot_required);
    const third = state.beginPoll(400).?;
    try std.testing.expect(state.finish(third, false, false));
}

test "sky and TEST_CREDIT inspector retain incomplete coverage and unknown held effect" {
    const band = sky.fromPositions(.{ .accepted = 7, .query_visible = 7, .projection = 7 }, 1, 2);
    try std.testing.expect(band.positionsMatch());
    try std.testing.expect(!band.complete());
    var book: ledger.Ledger = .{};
    try book.addAccount("garden", 1000);
    var store: intents.Store = .{};
    _ = try store.reserve(&book, ledger.control_branch_id, "lost", "garden", "garden", 100);
    try store.markUnknown("lost");
    const view = economy.build(&book, &store, "lost");
    try std.testing.expect(view.pending_effect);
    try std.testing.expectEqual(intents.Status.unknown, view.intent_status.?);
}
