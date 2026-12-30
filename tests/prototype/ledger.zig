const std = @import("std");
const rural = @import("rural");
const ledger = rural.economy_ledger;
const intent = rural.economy_intent;
const simulator = rural.economy_simulator;

fn fixture(book: *ledger.Ledger) !void {
    try book.addAccount("fixture-issuer", 10_000);
    try book.addAccount("garden", 0);
    try book.fundFixture(ledger.control_branch_id, "fund-garden", "fixture-issuer", "garden", 1_000);
}

test "TEST_CREDIT reserve 8.00 capture 2.50 and release 5.50 conserves total" {
    var book: ledger.Ledger = .{};
    try fixture(&book);
    const before = try book.totalBalance();
    var intents: intent.Store = .{};
    _ = try intents.reserve(&book, ledger.control_branch_id, "intent-0000000000000000000000000001", "garden", "fixture-issuer", 800);
    try std.testing.expectEqual(@as(i64, 200), book.find("garden").?.available());
    _ = try intents.capture(&book, ledger.control_branch_id, "capture-0001", "intent-0000000000000000000000000001", 250);
    _ = try intents.release(&book, ledger.control_branch_id, "release-0001", "intent-0000000000000000000000000001", 550);
    try std.testing.expectEqual(@as(i64, 750), book.find("garden").?.balance);
    try std.testing.expectEqual(@as(i64, 0), book.find("garden").?.held);
    try std.testing.expectEqual(before, try book.totalBalance());
}

test "control branch rejects overspending and copied data branch writes" {
    var book: ledger.Ledger = .{};
    try fixture(&book);
    var intents: intent.Store = .{};
    try std.testing.expectError(error.ControlBranchRequired, intents.reserve(&book, 3, "intent-data-copy", "garden", "fixture-issuer", 1));
    try std.testing.expectError(error.InsufficientAvailableCredit, intents.reserve(&book, ledger.control_branch_id, "intent-too-large", "garden", "fixture-issuer", 1_001));
    try std.testing.expectEqual(@as(i64, 1_000), book.find("garden").?.available());
}

test "stable identities charge once while conflicting reuse fails" {
    var book: ledger.Ledger = .{};
    try fixture(&book);
    var intents: intent.Store = .{};
    _ = try intents.reserve(&book, ledger.control_branch_id, "intent-idempotent", "garden", "fixture-issuer", 400);
    const original = try intents.capture(&book, ledger.control_branch_id, "capture-once", "intent-idempotent", 400);
    const retry = try intents.capture(&book, ledger.control_branch_id, "capture-once", "intent-idempotent", 400);
    try std.testing.expectEqualStrings(original.operation_id, retry.operation_id);
    try std.testing.expectEqual(@as(i64, 600), book.find("garden").?.balance);
    try std.testing.expectError(error.IdempotencyConflict, intents.reserve(&book, ledger.control_branch_id, "intent-idempotent", "garden", "fixture-issuer", 399));
}

test "lost reply holds funds and restart reconciliation does not dispatch another effect" {
    var book: ledger.Ledger = .{};
    try fixture(&book);
    var intents: intent.Store = .{};
    _ = try intents.reserve(&book, ledger.control_branch_id, "intent-lost", "garden", "fixture-issuer", 800);
    const receipt = try simulator.Simulator.dispatch(&intents, &book, ledger.control_branch_id, true, "lost-operation", "intent-lost", .lost_reply);
    try std.testing.expect(receipt == null);
    try std.testing.expectEqual(intent.Status.unknown, try simulator.Simulator.reconcile(&intents, "intent-lost"));
    try std.testing.expectEqual(@as(i64, 200), book.find("garden").?.available());
    try std.testing.expectError(error.AuthorityRecheckFailed, simulator.Simulator.dispatch(&intents, &book, ledger.control_branch_id, false, "later-operation", "intent-lost", .success));
    try std.testing.expectEqual(@as(i64, 800), book.find("garden").?.held);
}

test "simulator deterministically confirms or rejects after authority recheck" {
    var book: ledger.Ledger = .{};
    try fixture(&book);
    var intents: intent.Store = .{};
    _ = try intents.reserve(&book, ledger.control_branch_id, "intent-success", "garden", "fixture-issuer", 100);
    const success = (try simulator.Simulator.dispatch(&intents, &book, ledger.control_branch_id, true, "effect-success", "intent-success", .success)).?;
    try std.testing.expectEqual(intent.Status.confirmed, success.status);
    _ = try intents.reserve(&book, ledger.control_branch_id, "intent-reject", "garden", "fixture-issuer", 100);
    const rejected = (try simulator.Simulator.dispatch(&intents, &book, ledger.control_branch_id, true, "effect-reject", "intent-reject", .rejection)).?;
    try std.testing.expectEqual(intent.Status.rejected, rejected.status);
}

test "partial capture and release retries retain original receipt after terminal settlement" {
    var book: ledger.Ledger = .{};
    try fixture(&book);
    var store: intent.Store = .{};
    _ = try store.reserve(&book, 2, "partial", "garden", "fixture-issuer", 800);
    const captured = try store.capture(&book, 2, "partial-capture", "partial", 250);
    const released = try store.release(&book, 2, "partial-release", "partial", 550);
    const retry = try store.capture(&book, 2, "partial-capture", "partial", 250);
    try std.testing.expectEqual(captured.status, retry.status);
    const release_retry = try store.release(&book, 2, "partial-release", "partial", 550);
    try std.testing.expectEqual(released.status, release_retry.status);
    try std.testing.expectEqual(@as(i64, 750), book.find("garden").?.balance);
    try std.testing.expectEqual(@as(i64, 0), book.find("garden").?.held);
    try std.testing.expectError(error.IdempotencyConflict, store.release(&book, 2, "partial-capture", "partial", 250));
}
test "rejection retry returns original receipt after remaining reservation is zero" {
    var book: ledger.Ledger = .{};
    try fixture(&book);
    var store: intent.Store = .{};
    _ = try store.reserve(&book, 2, "reject", "garden", "fixture-issuer", 800);
    const first = try store.markRejected(&book, 2, "reject-op", "reject");
    const retry = try store.markRejected(&book, 2, "reject-op", "reject");
    try std.testing.expectEqual(first.amount, retry.amount);
    try std.testing.expectEqual(@as(i64, 0), book.find("garden").?.held);
}
test "receipt exhaustion refuses capture release and rejection before any mutation" {
    var book: ledger.Ledger = .{};
    try fixture(&book);
    var store: intent.Store = .{};
    _ = try store.reserve(&book, 2, "capacity", "garden", "fixture-issuer", 800);
    var ids: [96][20]u8 = undefined;
    for (&ids, 0..) |*id, i| _ = try store.release(&book, 2, try std.fmt.bufPrint(id, "release-{d}", .{i}), "capacity", 1);
    for (0..3) |operation| {
        var trial_book = book;
        var trial_store = store;
        const result = switch (operation) {
            0 => trial_store.capture(&trial_book, 2, "overflow", "capacity", 1),
            1 => trial_store.release(&trial_book, 2, "overflow", "capacity", 1),
            else => trial_store.markRejected(&trial_book, 2, "overflow", "capacity"),
        };
        try std.testing.expectError(error.ReceiptLimit, result);
        try std.testing.expectEqual(book.find("garden").?.balance, trial_book.find("garden").?.balance);
        try std.testing.expectEqual(book.find("garden").?.held, trial_book.find("garden").?.held);
        try std.testing.expectEqual(book.posting_count, trial_book.posting_count);
        try std.testing.expectEqual(store.find("capacity").?.captured, trial_store.find("capacity").?.captured);
        try std.testing.expectEqual(store.find("capacity").?.released, trial_store.find("capacity").?.released);
        try std.testing.expectEqual(store.find("capacity").?.status, trial_store.find("capacity").?.status);
    }
}
test "direct ledger capture retry never consumes another hold" {
    var book: ledger.Ledger = .{};
    try fixture(&book);
    try book.reserve(2, "garden", 800);
    try book.capture(2, "direct", "garden", "fixture-issuer", 250);
    try book.capture(2, "direct", "garden", "fixture-issuer", 250);
    try std.testing.expectEqual(@as(i64, 550), book.find("garden").?.held);
    try std.testing.expectEqual(@as(i64, 750), book.find("garden").?.balance);
}
test "simulator success retry reuses original captured amount instead of current remaining" {
    var book: ledger.Ledger = .{};
    try fixture(&book);
    var store: intent.Store = .{};
    _ = try store.reserve(&book, 2, "sim", "garden", "fixture-issuer", 100);
    const first = (try simulator.Simulator.dispatch(&store, &book, 2, true, "sim-op", "sim", .success)).?;
    const retry = (try simulator.Simulator.dispatch(&store, &book, 2, true, "sim-op", "sim", .success)).?;
    try std.testing.expectEqual(first.amount, retry.amount);
    try std.testing.expectEqual(@as(i64, 900), book.find("garden").?.balance);
}
test "exact intent receipt replay on a data branch remains forbidden" {
    var book: ledger.Ledger = .{};
    try fixture(&book);
    var store: intent.Store = .{};
    _ = try store.reserve(&book, 2, "protected", "garden", "fixture-issuer", 100);
    _ = try store.capture(&book, 2, "protected-op", "protected", 100);
    try std.testing.expectError(error.ControlBranchRequired, store.capture(&book, 3, "protected-op", "protected", 100));
}
test "posting capacity permits exact replay but rejects new posting" {
    var book: ledger.Ledger = .{};
    try fixture(&book);
    var ids: [127][20]u8 = undefined;
    for (&ids, 0..) |*id, i| try book.fundFixture(2, try std.fmt.bufPrint(id, "fund-{d}", .{i}), "fixture-issuer", "garden", 1);
    const balance = book.find("garden").?.balance;
    try book.fundFixture(2, "fund-garden", "fixture-issuer", "garden", 1000);
    try std.testing.expectEqual(balance, book.find("garden").?.balance);
    try std.testing.expectError(error.PostingLimit, book.fundFixture(2, "new", "fixture-issuer", "garden", 1));
}
test "fixture funding cannot spend another reservation's held balance" {
    var book: ledger.Ledger = .{};
    try fixture(&book);
    try book.reserve(2, "fixture-issuer", 9000);
    try std.testing.expectError(error.InsufficientAvailableCredit, book.fundFixture(2, "steal-hold", "fixture-issuer", "garden", 1));
    try std.testing.expectEqual(@as(i64, 9000), book.find("fixture-issuer").?.balance);
    try std.testing.expectEqual(@as(i64, 9000), book.find("fixture-issuer").?.held);
}
test "simulator missing intent returns typed error" {
    var book: ledger.Ledger = .{};
    try fixture(&book);
    var store: intent.Store = .{};
    try std.testing.expectError(error.UnknownIntent, simulator.Simulator.dispatch(&store, &book, 2, true, "missing-op", "missing", .success));
}

test "funding and capture cannot reuse the same posting identity" {
    var book: ledger.Ledger = .{};
    try fixture(&book);
    try book.fundFixture(2, "cross-kind", "garden", "fixture-issuer", 250);
    var store: intent.Store = .{};
    _ = try store.reserve(&book, 2, "cross-intent", "garden", "fixture-issuer", 500);
    try std.testing.expectError(error.IdempotencyConflict, store.capture(&book, 2, "cross-kind", "cross-intent", 250));
    try std.testing.expectEqual(@as(i64, 500), book.find("garden").?.held);
    try std.testing.expectEqual(@as(i64, 0), store.find("cross-intent").?.captured);
    _ = try store.capture(&book, 2, "capture-kind", "cross-intent", 250);
    try std.testing.expectError(error.ReceiptConflict, book.fundFixture(2, "capture-kind", "garden", "fixture-issuer", 250));
    try std.testing.expectEqual(@as(i64, 250), book.find("garden").?.held);
}

test "partial release replay and authority checks survive full receipt capacity" {
    var book: ledger.Ledger = .{};
    try fixture(&book);
    var store: intent.Store = .{};
    _ = try store.reserve(&book, 2, "release-retry", "garden", "fixture-issuer", 800);
    var ids: [96][20]u8 = undefined;
    for (&ids, 0..) |*id, i| _ = try store.release(&book, 2, try std.fmt.bufPrint(id, "part-{d}", .{i}), "release-retry", 1);
    const before = book.find("garden").?.held;
    const retry = try store.release(&book, 2, "part-0", "release-retry", 1);
    try std.testing.expectEqual(intent.Status.pending, retry.status);
    try std.testing.expectEqual(before, book.find("garden").?.held);
    try std.testing.expectError(error.ControlBranchRequired, store.release(&book, 3, "part-0", "release-retry", 1));
    try std.testing.expectError(error.IdempotencyConflict, store.capture(&book, 2, "part-0", "release-retry", 1));
}
test "simulator rejection retry preserves receipt and checks current authority first" {
    var book: ledger.Ledger = .{};
    try fixture(&book);
    var store: intent.Store = .{};
    _ = try store.reserve(&book, 2, "reject-retry", "garden", "fixture-issuer", 100);
    const first = (try simulator.Simulator.dispatch(&store, &book, 2, true, "reject-retry-op", "reject-retry", .rejection)).?;
    const retry = (try simulator.Simulator.dispatch(&store, &book, 2, true, "reject-retry-op", "reject-retry", .rejection)).?;
    try std.testing.expectEqual(first.amount, retry.amount);
    try std.testing.expectError(error.AuthorityRecheckFailed, simulator.Simulator.dispatch(&store, &book, 2, false, "reject-retry-op", "reject-retry", .rejection));
    try std.testing.expectError(error.ControlBranchRequired, store.markRejected(&book, 3, "reject-retry-op", "reject-retry"));
}

test "intent capture cannot adopt a direct ledger posting without its own receipt" {
    var book: ledger.Ledger = .{};
    try fixture(&book);
    try book.reserve(2, "garden", 100);
    try book.capture(2, "orphan", "garden", "fixture-issuer", 100);
    var store: intent.Store = .{};
    _ = try store.reserve(&book, 2, "new-owner", "garden", "fixture-issuer", 100);
    try std.testing.expectError(error.IdempotencyConflict, store.capture(&book, 2, "orphan", "new-owner", 100));
    try std.testing.expectEqual(@as(i64, 900), book.find("garden").?.balance);
    try std.testing.expectEqual(@as(i64, 100), book.find("garden").?.held);
    try std.testing.expectEqual(@as(i64, 0), store.find("new-owner").?.captured);
    try std.testing.expectEqual(intent.Status.pending, store.find("new-owner").?.status);
    try std.testing.expectEqual(@as(usize, 0), store.receipt_count);
}

test "intent missing issuer refusal leaves holds and intent count unchanged" {
    var book: ledger.Ledger = .{};
    try fixture(&book);
    var store: intent.Store = .{};
    const before = try book.totalBalance();
    try std.testing.expectError(error.UnknownAccount, store.reserve(&book, 2, "missing-issuer", "garden", "absent", 800));
    try std.testing.expectEqual(@as(i64, 0), book.find("garden").?.held);
    try std.testing.expectEqual(@as(usize, 0), store.intent_count);
    try std.testing.expectEqual(@as(usize, 0), store.receipt_count);
    try std.testing.expectEqual(before, try book.totalBalance());
    const original = try store.reserve(&book, 2, "valid", "garden", "fixture-issuer", 100);
    const retry = try store.reserve(&book, 2, "valid", "garden", "fixture-issuer", 100);
    try std.testing.expect(original == retry);
    try std.testing.expectEqual(@as(i64, 100), book.find("garden").?.held);
    try std.testing.expectError(error.IdempotencyConflict, store.reserve(&book, 2, "valid", "garden", "absent", 100));
    try std.testing.expectEqual(@as(usize, 1), store.intent_count);
}
