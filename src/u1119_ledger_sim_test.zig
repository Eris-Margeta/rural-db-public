const std = @import("std");
const ledger = @import("economy/ledger.zig");
const records = @import("economy/records.zig");
const simulator = @import("economy/simulator.zig");

const testing = std.testing;
const control = ledger.control_branch_id;
const issuer = "fixture-issuer";
const payer_a = "fixture-a";
const payer_b = "fixture-b";
const supply: i64 = 10_000;

fn reserve(wallet: *records.Record, id: []const u8, payer: []const u8, amount: i64) !void {
    _ = try wallet.intents.reserve(&wallet.book, control, id, payer, issuer, amount);
    wallet.bindings[wallet.binding_count] = .{
        .intent_id = id,
        .principal = payer,
        .mandate_id = @splat(1),
        .mandate_revision = 1,
        .compass_id = @splat(2),
        .compass_revision = 1,
        .session_id = @splat(3),
    };
    wallet.binding_count += 1;
}

fn expectSupply(book: *const ledger.Ledger) !void {
    try testing.expectEqual(supply, try book.totalBalance());
    for (book.accounts[0..book.account_count]) |account| {
        try testing.expect(account.balance >= 0);
        try testing.expect(account.held >= 0);
        try testing.expect(account.available() >= 0);
    }
}

fn simulate(a: std.mem.Allocator, seed: u64) ![]const u8 {
    var prng = std.Random.DefaultPrng.init(seed);
    const random = prng.random();
    var wallet = try records.init();
    const length = 12;
    const outcomes = [_]simulator.Outcome{ .success, .rejection, .lost_reply };
    const first_outcome = random.uintLessThan(usize, outcomes.len);
    var ids: [length][3][32]u8 = undefined;
    for (&ids, 0..) |*row, step| {
        for (row, 0..) |*id, kind| {
            _ = try std.fmt.bufPrint(id, "{x:0>32}", .{step * row.len + kind + 1});
        }
        const payer = if (random.boolean()) payer_a else payer_b;
        const grant = random.intRangeAtMost(i64, 3, 80);
        // Each sequence exercises all outcomes while the seed varies their order.
        const outcome = if (step < outcomes.len) outcomes[(step + first_outcome) % outcomes.len] else random.enumValue(simulator.Outcome);
        errdefer std.debug.print("step={d} payer={s} grant={d} outcome={s}\n", .{ step, payer, grant, @tagName(outcome) });

        try reserve(&wallet, &row[0], payer, grant);
        try expectSupply(&wallet.book);
        const captured = random.intRangeAtMost(i64, 1, grant - 1);
        _ = try wallet.intents.capture(&wallet.book, control, &row[1], &row[0], captured);
        try expectSupply(&wallet.book);

        const receipt = try simulator.Simulator.dispatch(&wallet.intents, &wallet.book, control, true, &row[2], &row[0], outcome);
        const status = try simulator.Simulator.reconcile(&wallet.intents, &row[0]);
        switch (outcome) {
            .success, .rejection => {
                const terminal = receipt orelse return error.MissingSimulatorReceipt;
                try testing.expectEqual(grant - captured, terminal.amount);
                const expected_status: @TypeOf(status) = if (outcome == .success) .confirmed else .rejected;
                try testing.expectEqual(expected_status, status);
                try testing.expectEqual(status, terminal.status);
            },
            .lost_reply => {
                try testing.expect(receipt == null);
                try testing.expectEqual(.unknown, status);
            },
        }
        try expectSupply(&wallet.book);
    }
    return records.encode(a, wallet);
}

fn accountIndex(id: []const u8) !usize {
    const names = [_][]const u8{ issuer, payer_a, payer_b };
    for (names, 0..) |name, i| {
        if (std.mem.eql(u8, name, id)) return i;
    }
    return error.UnexpectedAccount;
}

fn expectReplay(book: *const ledger.Ledger) !void {
    var balances = [_]i64{ supply, 0, 0 };
    for (book.postings[0..book.posting_count]) |posting| {
        const debit = try accountIndex(posting.debit_account);
        const credit = try accountIndex(posting.credit_account);
        try testing.expect(debit != credit);
        try testing.expect(posting.amount > 0 and posting.amount <= balances[debit]);
        balances[debit] -= posting.amount;
        balances[credit] += posting.amount;
    }
    try testing.expectEqual(balances.len, book.account_count);
    for (book.accounts[0..book.account_count]) |account| {
        try testing.expectEqual(balances[try accountIndex(account.id)], account.balance);
    }
}

test "500 seeded simulator sequences conserve supply and exactly replay persisted balances" {
    const first_seed: u64 = 0x1119_1ed6_e2;
    for (0..500) |sequence| {
        const seed = first_seed + @as(u64, @intCast(sequence));
        errdefer std.debug.print("ledger simulator seed=0x{x}\n", .{seed});
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const a = arena.allocator();

        const first = try simulate(a, seed);
        try testing.expectEqualSlices(u8, first, try simulate(a, seed));
        const decoded = try records.decode(a, first);
        try expectSupply(&decoded.book);
        try expectReplay(&decoded.book);
    }
}

test "wallet rejects a first intent one unit above its grant with credit to spare" {
    const state = @import("engine/state.zig");
    const Map = @import("storage/persistent_map.zig").Map;
    const consent = @import("intent/consent.zig");
    const intent_records = @import("intent/records.zig");
    const wallet = @import("service/wallet.zig");
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var compass: intent_records.CompassRecord = .{
        .id = @splat(1),
        .value = try @import("intent/compass.zig").Compass.init(payer_a, "shared-project"),
    };
    try compass.value.addPriority(.{ .name = "care", .definition = "care", .desired_outcome = "care", .preferred_tradeoff = "time", .hard_boundary = "consent", .value = .unmeasured });
    compass.value.revision = 1;
    var grant: consent.Record = .{
        .kind = .personal,
        .mandate = .{
            .id = @splat(2),
            .compass_id = compass.id,
            .value = try @import("intent/mandate.zig").Mandate.init(payer_a, "shared-project", 1, 100),
        },
    };
    grant.mandate.value.permitted_actions = "test_credit_transfer";
    grant.mandate.value.permitted_evidence = "compass_summary";
    grant.mandate.value.resource_ceiling = 9;
    grant.mandate.value.participant_count = 1;
    grant.mandate.value.participants[0] = payer_a;

    const genesis = try records.encode(a, try records.init());
    var empty = Map.init(a);
    defer empty.deinit();
    var main_map = try empty.put(try intent_records.compassKey(a, compass.id), try intent_records.encodeCompass(a, compass));
    defer main_map.deinit();
    var mandates = try empty.put(try intent_records.mandateKey(a, grant.mandate.id), try consent.encode(a, grant));
    defer mandates.deinit();
    var control_map = try mandates.put(records.key, genesis);
    defer control_map.deinit();
    var main = try state.Snapshot.fromMap(a, &main_map, 1);
    defer main.deinit();
    var snapshot = try state.Snapshot.fromMap(a, &control_map, control);
    defer snapshot.deinit();

    const request =
        \\{"id":"03030303030303030303030303030303","mandate_id":"02020202020202020202020202020202",
        \\"expected_mandate_revision":"1","expected_revision":"1","amount":"10"}
    ;
    const value = try std.json.parseFromSliceLeaky(std.json.Value, a, request, .{});
    var args = value.object;
    try testing.expectError(error.LimitExceeded, wallet.plan(a, &snapshot, &main, payer_a, "wallet_reserve", args, 1, @splat(1), @splat(4)));
    try testing.expectEqualSlices(u8, genesis, snapshot.get(records.key) orelse return error.MissingWallet);
    try args.put(a, "amount", .{ .string = "9" });
    const accepted = try wallet.plan(a, &snapshot, &main, payer_a, "wallet_reserve", args, 1, @splat(1), @splat(4));
    const next = try records.decode(a, accepted.put.value);
    try testing.expectEqual(@as(i64, 9), next.intents.intents[0].reserved);
    try testing.expectEqual(@as(usize, 1), next.intents.intent_count);
}

test "simulator records stay synthetic and refuse live asset or activation fields" {
    const seed: u64 = 0x1119;
    errdefer std.debug.print("ledger simulator seed=0x{x}\n", .{seed});
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bytes = try simulate(a, seed);
    const value = try std.json.parseFromSliceLeaky(std.json.Value, a, bytes, .{});
    var object = value.object;
    const asset = object.get("asset") orelse return error.MissingAsset;
    try testing.expectEqual(.string, std.meta.activeTag(asset));
    try testing.expectEqualStrings("TEST_CREDIT", asset.string);
    try testing.expect(!object.contains("money_live"));

    try object.put(a, "asset", .{ .string = "EUR" });
    const foreign_asset = try std.json.Stringify.valueAlloc(a, std.json.Value{ .object = object }, .{});
    try testing.expectError(error.InvalidWalletRecord, records.decode(a, foreign_asset));

    try object.put(a, "asset", asset);
    try object.put(a, "money_live", .{ .bool = true });
    const activation = try std.json.Stringify.valueAlloc(a, std.json.Value{ .object = object }, .{});
    try testing.expectError(error.InvalidWalletRecord, records.decode(a, activation));
}

test "release and simulator rejection cannot claim a fixture posting identity" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const id = "00000000000000000000000000000001";
    const collision = "fixture-fund-a";
    var wallet = try records.init();
    try reserve(&wallet, id, payer_a, 10);
    const before = try records.encode(a, wallet);

    try testing.expectError(error.IdempotencyConflict, wallet.intents.release(&wallet.book, control, collision, id, 1));
    try testing.expectEqualSlices(u8, before, try records.encode(a, wallet));
    try testing.expectError(error.IdempotencyConflict, simulator.Simulator.dispatch(&wallet.intents, &wallet.book, control, true, collision, id, .rejection));
    try testing.expectEqualSlices(u8, before, try records.encode(a, wallet));
}
