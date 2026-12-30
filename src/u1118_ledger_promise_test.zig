const std = @import("std");
const ledger = @import("economy/ledger.zig");
const intent = @import("economy/intent.zig");
const records = @import("economy/records.zig");
const Simulator = @import("economy/simulator.zig").Simulator;

const testing = std.testing;
const Ledger = ledger.Ledger;
const control = ledger.control_branch_id;
const max_amount = std.math.maxInt(i64);
const nonpositive = [_]i64{ std.math.minInt(i64), -1, 0 };

fn emptyBook() Ledger {
    return .{
        .accounts = @splat(.{ .id = "", .balance = 0 }),
        .postings = @splat(.{ .operation = .fund, .receipt_id = "", .debit_account = "", .credit_account = "", .amount = 0 }),
    };
}

const BookBytes = [@sizeOf(Ledger)]u8;

fn snapshot(book: *const Ledger) BookBytes {
    var bytes: BookBytes = undefined;
    @memcpy(&bytes, std.mem.asBytes(book));
    return bytes;
}

fn expectUnchanged(before: *const BookBytes, book: *const Ledger) !void {
    try testing.expectEqualSlices(u8, before, std.mem.asBytes(book));
}

test "ledger opening balances preserve i64 bounds and summation refuses overflow" {
    var book = emptyBook();
    for (nonpositive[0..2]) |amount| {
        const before = snapshot(&book);
        try testing.expectError(error.InvalidAccount, book.addAccount("negative", amount));
        try expectUnchanged(&before, &book);
    }
    try book.addAccount("empty", 0);
    try book.addAccount("maximum", max_amount);
    try testing.expectEqual(@as(i64, 0), book.find("empty").?.balance);
    try testing.expectEqual(@as(i64, max_amount), try book.totalBalance());
    try book.addAccount("extra", 1);
    const before = snapshot(&book);
    try testing.expectError(error.Overflow, book.totalBalance());
    try expectUnchanged(&before, &book);
}

test "ledger amount boundaries give typed refusals and handle an exact maximum transfer" {
    var book = emptyBook();
    try book.addAccount("issuer", max_amount);
    try book.addAccount("payer", 0);
    const before = snapshot(&book);
    for (nonpositive) |amount| {
        try testing.expectError(error.InvalidPosting, book.fundFixture(control, "fund", "issuer", "payer", amount));
        try expectUnchanged(&before, &book);
        try testing.expectError(error.InvalidAmount, book.reserve(control, "issuer", amount));
        try expectUnchanged(&before, &book);
        try testing.expectError(error.InvalidAmount, book.capture(control, "capture", "issuer", "payer", amount));
        try expectUnchanged(&before, &book);
        try testing.expectError(error.InvalidAmount, book.release(control, "issuer", amount));
        try expectUnchanged(&before, &book);
    }
    try testing.expectError(error.InsufficientBalance, book.fundFixture(control, "fund", "payer", "issuer", max_amount));
    try expectUnchanged(&before, &book);
    try testing.expectError(error.InsufficientAvailableCredit, book.reserve(control, "payer", max_amount));
    try expectUnchanged(&before, &book);
    try testing.expectError(error.InsufficientHeldCredit, book.capture(control, "capture", "payer", "issuer", max_amount));
    try expectUnchanged(&before, &book);
    try testing.expectError(error.InsufficientHeldCredit, book.release(control, "payer", max_amount));
    try expectUnchanged(&before, &book);

    try book.fundFixture(control, "fund", "issuer", "payer", max_amount);
    try testing.expectEqual(@as(i64, max_amount), book.find("payer").?.balance);
    try testing.expectEqual(@as(i64, 0), book.find("issuer").?.balance);
    try book.reserve(control, "payer", max_amount);
    try testing.expectEqual(@as(i64, 0), book.find("payer").?.available());
    try book.release(control, "payer", max_amount);
    try testing.expectEqual(@as(i64, 0), book.find("payer").?.held);
    try book.reserve(control, "payer", max_amount);
    try book.capture(control, "capture", "payer", "issuer", max_amount);
    try testing.expectEqual(@as(i64, max_amount), book.find("issuer").?.balance);
    try testing.expectEqual(@as(i64, 0), book.find("payer").?.balance);
    try testing.expectEqual(@as(i64, 0), book.find("payer").?.held);
    try testing.expectEqual(@as(i64, max_amount), book.lookupPosting("capture").?.amount);
    try testing.expectEqual(@as(i64, max_amount), try book.totalBalance());
}

test "ledger refuses reserving past available credit and releasing past held credit" {
    var book = emptyBook();
    try book.addAccount("payer", 50);
    try book.reserve(control, "payer", 35);
    const before = snapshot(&book);
    try testing.expectError(error.InsufficientAvailableCredit, book.reserve(control, "payer", 16));
    try expectUnchanged(&before, &book);
    try testing.expectError(error.InsufficientHeldCredit, book.release(control, "payer", 36));
    try expectUnchanged(&before, &book);
}

test "ledger credit overflow leaves both accounts and the full posting table byte-identical" {
    var book = emptyBook();
    try book.addAccount("payer", 4);
    try book.addAccount("issuer", max_amount - 1);
    try book.fundFixture(control, "prior", "payer", "issuer", 1);
    try book.reserve(control, "payer", 2);
    const before = snapshot(&book);
    try testing.expectError(error.Overflow, book.fundFixture(control, "overfund", "payer", "issuer", 1));
    try expectUnchanged(&before, &book);
    try testing.expectError(error.Overflow, book.capture(control, "overcapture", "payer", "issuer", 2));
    try expectUnchanged(&before, &book);
    try testing.expect(book.lookupPosting("overcapture") == null);
}

test "ledger refuses capture at posting capacity without consuming the hold" {
    var book = emptyBook();
    try book.addAccount("payer", 2);
    try book.addAccount("issuer", 2);
    var ids: [ledger.max_postings][24]u8 = undefined;
    for (&ids, 0..) |*buffer, index| {
        const id = try std.fmt.bufPrint(buffer, "fund-{d}", .{index});
        const payer_debits = index % 2 == 0;
        try book.fundFixture(control, id, if (payer_debits) "payer" else "issuer", if (payer_debits) "issuer" else "payer", 1);
    }
    try book.reserve(control, "payer", 1);
    const before = snapshot(&book);
    try testing.expectError(error.PostingLimit, book.capture(control, "no-slot", "payer", "issuer", 1));
    try expectUnchanged(&before, &book);
}

test "ledger rejects duplicate account IDs and unknown accounts in every operation" {
    var book = emptyBook();
    try book.addAccount("payer", 10);
    try book.reserve(control, "payer", 2);
    const before = snapshot(&book);
    try testing.expectError(error.DuplicateAccount, book.addAccount("payer", 100));
    try expectUnchanged(&before, &book);
    try testing.expectError(error.UnknownAccount, book.fundFixture(control, "fund", "absent", "payer", 1));
    try expectUnchanged(&before, &book);
    try testing.expectError(error.UnknownAccount, book.fundFixture(control, "fund", "payer", "absent", 1));
    try expectUnchanged(&before, &book);
    try testing.expectError(error.UnknownAccount, book.reserve(control, "absent", 1));
    try expectUnchanged(&before, &book);
    try testing.expectError(error.UnknownAccount, book.capture(control, "capture", "absent", "payer", 1));
    try expectUnchanged(&before, &book);
    try testing.expectError(error.UnknownAccount, book.capture(control, "capture", "payer", "absent", 1));
    try expectUnchanged(&before, &book);
    try testing.expectError(error.UnknownAccount, book.release(control, "absent", 1));
    try expectUnchanged(&before, &book);
}

test "ledger receipt replay preserves the original posting and applies each effect once" {
    var book = emptyBook();
    try book.addAccount("issuer", 20);
    try book.addAccount("payer", 0);
    try book.fundFixture(control, "fund", "issuer", "payer", 10);
    try book.reserve(control, "payer", 8);
    try book.capture(control, "capture", "payer", "issuer", 3);
    const original_fund = book.lookupPosting("fund").?;
    const original_capture = book.lookupPosting("capture").?;
    try testing.expectEqualDeep(ledger.Posting{
        .operation = .capture,
        .receipt_id = "capture",
        .debit_account = "payer",
        .credit_account = "issuer",
        .amount = 3,
    }, original_capture);
    try testing.expectEqual(@as(i64, 7), book.find("payer").?.balance);
    try testing.expectEqual(@as(i64, 5), book.find("payer").?.held);
    try testing.expectEqual(@as(i64, 13), book.find("issuer").?.balance);
    try testing.expectEqual(@as(usize, 2), book.posting_count);
    const before = snapshot(&book);

    try book.fundFixture(control, "fund", "issuer", "payer", 10);
    try expectUnchanged(&before, &book);
    try book.capture(control, "capture", "payer", "issuer", 3);
    try expectUnchanged(&before, &book);
    try testing.expectEqualDeep(original_fund, book.lookupPosting("fund").?);
    try testing.expectEqualDeep(original_capture, book.lookupPosting("capture").?);
    try testing.expectError(error.ReceiptConflict, book.capture(control, "capture", "payer", "issuer", 4));
    try expectUnchanged(&before, &book);
}

test "intent reserve capture and release reject out-of-budget i64 extremes" {
    var book = emptyBook();
    try book.addAccount("payer", 10);
    try book.addAccount("issuer", 0);
    var store: intent.Store = .{};
    const original = (try store.reserve(&book, control, "intent", "payer", "issuer", 4)).*;
    const before = snapshot(&book);

    for (nonpositive ++ [_]i64{max_amount}) |amount| {
        const reserve_error = if (amount == max_amount) error.InsufficientAvailableCredit else error.InvalidIntent;
        try testing.expectError(reserve_error, store.reserve(&book, control, "other", "payer", "issuer", amount));
        try expectUnchanged(&before, &book);
        try testing.expectError(error.InvalidCapture, store.capture(&book, control, "capture", "intent", amount));
        try expectUnchanged(&before, &book);
        try testing.expectError(error.InvalidRelease, store.release(&book, control, "release", "intent", amount));
        try expectUnchanged(&before, &book);
        try testing.expectEqualDeep(original, store.find("intent").?.*);
        try testing.expectEqual(@as(usize, 1), store.intent_count);
        try testing.expectEqual(@as(usize, 0), store.receipt_count);
    }
}

test "wallet snapshot preserves original simulator and intent receipts for replay" {
    const allocator = testing.allocator;
    const intent_id = "00000000000000000000000000000001";
    const capture_id = "00000000000000000000000000000002";
    const release_id = "00000000000000000000000000000003";
    const settle_id = "00000000000000000000000000000004";
    var wallet = try records.init();
    _ = try wallet.intents.reserve(&wallet.book, control, intent_id, "fixture-a", "fixture-issuer", 800);
    wallet.bindings[0] = .{
        .intent_id = intent_id,
        .principal = "fixture-a",
        .mandate_id = @splat(1),
        .mandate_revision = 1,
        .compass_id = @splat(2),
        .compass_revision = 1,
        .session_id = @splat(3),
    };
    wallet.binding_count = 1;
    const capture = try wallet.intents.capture(&wallet.book, control, capture_id, intent_id, 250);
    const release = try wallet.intents.release(&wallet.book, control, release_id, intent_id, 100);
    const settled = (try Simulator.dispatch(&wallet.intents, &wallet.book, control, true, settle_id, intent_id, .success)).?;
    const posting = wallet.book.lookupPosting(settle_id).?;
    try testing.expectEqual(intent.Status.pending, capture.status);
    try testing.expectEqual(intent.Status.pending, release.status);
    try testing.expectEqual(intent.Status.confirmed, settled.status);
    try testing.expectEqual(@as(i64, 450), settled.amount);
    try testing.expectEqual(@as(i64, 300), wallet.book.find("fixture-a").?.balance);

    const persisted = try records.encode(allocator, wallet);
    defer allocator.free(persisted);
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var restored = try records.decode(arena.allocator(), persisted);

    try testing.expectEqual(intent.Status.confirmed, try Simulator.reconcile(&restored.intents, intent_id));
    try testing.expectEqualDeep(capture, try restored.intents.capture(&restored.book, control, capture_id, intent_id, 250));
    try testing.expectEqualDeep(release, try restored.intents.release(&restored.book, control, release_id, intent_id, 100));
    const retry = (try Simulator.dispatch(&restored.intents, &restored.book, control, true, settle_id, intent_id, .success)).?;
    try testing.expectEqualDeep(settled, retry);
    try restored.book.capture(control, settle_id, "fixture-a", "fixture-issuer", 450);
    try testing.expectEqualDeep(posting, restored.book.lookupPosting(settle_id).?);
    try testing.expectError(error.IdempotencyConflict, restored.intents.capture(&restored.book, control, capture_id, intent_id, 251));
    try testing.expectEqual(@as(i64, 10_000), try restored.book.totalBalance());
    const after_retry = try records.encode(allocator, restored);
    defer allocator.free(after_retry);
    try testing.expectEqualSlices(u8, persisted, after_retry);
}

test "seeded ledger operations conserve balances against an i128 reference model" {
    const seed: u64 = 0x4c45444745523138;
    const trials = 768;
    const names = [_][]const u8{ "orchard", "garden", "market", "pantry" };
    const Operation = enum { fund, reserve, capture, release };
    const ModelAccount = struct { balance: i128 = 100, held: i128 = 0 };
    var random_state = std.Random.DefaultPrng.init(seed);
    const random = random_state.random();
    var book = emptyBook();
    var model = [_]ModelAccount{.{}} ** names.len;
    for (names) |name| try book.addAccount(name, 100);
    const opening_total: i128 = 100 * names.len;
    var ids: [trials][24]u8 = undefined;
    var postings: usize = 0;
    var applied = [_]usize{0} ** @typeInfo(Operation).@"enum".fields.len;
    var refused = applied;
    errdefer std.debug.print("ledger model seed=0x{x}\n", .{seed});

    for (&ids, 0..) |*buffer, trial| {
        const op = random.enumValue(Operation);
        const from = random.uintLessThan(usize, names.len);
        const to = (from + random.intRangeAtMost(usize, 1, names.len - 1)) % names.len;
        const amount = random.intRangeAtMost(i64, 1, 140);
        const units: i128 = amount;
        const receipt_id = try std.fmt.bufPrint(buffer, "trial-{d}", .{trial});
        errdefer std.debug.print("trial={d} operation={s} from={s} to={s} amount={d}\n", .{ trial, @tagName(op), names[from], names[to], amount });
        const debit = &model[from];
        const credit = &model[to];
        const available = debit.balance - debit.held;
        const expected_error: ?anyerror = switch (op) {
            .fund => if (postings == ledger.max_postings) error.PostingLimit else if (units > debit.balance) error.InsufficientBalance else if (units > available) error.InsufficientAvailableCredit else null,
            .reserve => if (units > available) error.InsufficientAvailableCredit else null,
            .capture => if (units > debit.held) error.InsufficientHeldCredit else if (postings == ledger.max_postings) error.PostingLimit else null,
            .release => if (units > debit.held) error.InsufficientHeldCredit else null,
        };
        const result = switch (op) {
            .fund => book.fundFixture(control, receipt_id, names[from], names[to], amount),
            .reserve => book.reserve(control, names[from], amount),
            .capture => book.capture(control, receipt_id, names[from], names[to], amount),
            .release => book.release(control, names[from], amount),
        };
        if (expected_error) |err| {
            try testing.expectError(err, result);
            refused[@intFromEnum(op)] += 1;
            try testing.expect(book.lookupPosting(receipt_id) == null);
        } else {
            try result;
            applied[@intFromEnum(op)] += 1;
            switch (op) {
                .fund => {},
                .reserve => debit.held += units,
                .capture, .release => debit.held -= units,
            }
            switch (op) {
                .fund, .capture => {
                    debit.balance -= units;
                    credit.balance += units;
                    postings += 1;
                    try testing.expectEqualDeep(ledger.Posting{
                        .operation = if (op == .fund) .fund else .capture,
                        .receipt_id = receipt_id,
                        .debit_account = names[from],
                        .credit_account = names[to],
                        .amount = amount,
                    }, book.lookupPosting(receipt_id).?);
                },
                .reserve, .release => try testing.expect(book.lookupPosting(receipt_id) == null),
            }
        }

        var model_total: i128 = 0;
        for (names, model) |name, expected| {
            const actual = book.find(name).?;
            try testing.expectEqual(expected.balance, @as(i128, actual.balance));
            try testing.expectEqual(expected.held, @as(i128, actual.held));
            try testing.expectEqual(expected.balance - expected.held, @as(i128, actual.available()));
            model_total += expected.balance;
        }
        try testing.expectEqual(opening_total, model_total);
        try testing.expectEqual(model_total, @as(i128, try book.totalBalance()));
        try testing.expectEqual(postings, book.posting_count);
    }
    for (applied, refused) |successes, failures| {
        try testing.expect(successes > 0);
        try testing.expect(failures > 0);
    }
}
