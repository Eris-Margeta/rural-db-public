//! Read-only synthetic TEST_CREDIT receipt inspector.
const ledger = @import("../economy/ledger.zig");
const intent = @import("../economy/intent.zig");

pub const Account = ledger.Account;
pub const Model = struct {
    asset: []const u8 = ledger.asset,
    scale: u8 = ledger.scale,
    accounts: []const Account,
    intent_id: ?[]const u8,
    intent_status: ?intent.Status,
    pending_effect: bool,
    receipt_count: usize,
};

pub fn build(book: *const ledger.Ledger, intents: *const intent.Store, selected_intent_id: ?[]const u8) Model {
    const accounts: []const Account = book.accounts[0..book.account_count];
    // `find` predates const-correct lookup; the inspector never mutates it.
    const selected = if (selected_intent_id) |id| @constCast(intents).find(id) else null;
    const state = if (selected) |item| item.status else null;
    return .{ .accounts = accounts, .intent_id = if (selected) |item| item.id else null, .intent_status = state, .pending_effect = if (state) |value| value == .pending or value == .unknown else false, .receipt_count = intents.receipt_count };
}
