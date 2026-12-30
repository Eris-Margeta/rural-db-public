//! Deterministic local external-effect simulator. It never contacts a rail.

const intent = @import("intent.zig");
const ledger = @import("ledger.zig");
const std = @import("std");

pub const Outcome = enum { success, rejection, lost_reply };

pub const Simulator = struct {
    pub fn dispatch(store: *intent.Store, book: *ledger.Ledger, branch_id: u64, authority_current: bool, operation_id: []const u8, intent_id: []const u8, outcome: Outcome) !?intent.Receipt {
        if (branch_id != ledger.control_branch_id or !authority_current) return error.AuthorityRecheckFailed;
        if (outcome != .lost_reply) {
            const operation: intent.Operation = if (outcome == .success) .capture else .reject;
            if (try store.lookupOperation(operation_id, intent_id, operation)) |receipt| return receipt;
        }
        return switch (outcome) {
            .success => try store.capture(book, branch_id, operation_id, intent_id, try remaining(store, intent_id)),
            .rejection => try store.markRejected(book, branch_id, operation_id, intent_id),
            .lost_reply => blk: {
                try store.markUnknown(intent_id);
                break :blk null;
            },
        };
    }

    /// Restart reconciliation observes, but never invents, an external effect.
    pub fn reconcile(store: *intent.Store, intent_id: []const u8) !intent.Status {
        const item = store.find(intent_id) orelse return error.UnknownIntent;
        return item.status;
    }

    fn remaining(store: *intent.Store, intent_id: []const u8) !i64 {
        const item = store.find(intent_id) orelse return error.UnknownIntent;
        return item.reserved - item.captured - item.released;
    }
};

test "local simulator preserves the TEST_CREDIT reservation example and lost hold" {
    var book: ledger.Ledger = .{};
    try book.addAccount("fixture-issuer", 10_000);
    try book.addAccount("garden", 0);
    try book.fundFixture(ledger.control_branch_id, "fund", "fixture-issuer", "garden", 1_000);
    const total = try book.totalBalance();
    var store: intent.Store = .{};
    _ = try store.reserve(&book, ledger.control_branch_id, "example", "garden", "fixture-issuer", 800);
    _ = try store.capture(&book, ledger.control_branch_id, "capture", "example", 250);
    _ = try store.release(&book, ledger.control_branch_id, "release", "example", 550);
    try std.testing.expectEqual(total, try book.totalBalance());
    try std.testing.expectEqual(@as(i64, 750), book.find("garden").?.balance);
    _ = try store.reserve(&book, ledger.control_branch_id, "lost", "garden", "fixture-issuer", 100);
    try std.testing.expect((try Simulator.dispatch(&store, &book, ledger.control_branch_id, true, "lost-op", "lost", .lost_reply)) == null);
    try std.testing.expectEqual(intent.Status.unknown, try Simulator.reconcile(&store, "lost"));
    try std.testing.expectEqual(@as(i64, 100), book.find("garden").?.held);
}
