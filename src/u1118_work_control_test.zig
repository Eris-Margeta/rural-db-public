const std = @import("std");
const rural = @import("rural");
const testing = std.testing;
const work = rural.service_work;
const records = rural.work_records;
const state = rural.state_engine;
const catalog = rural.control_catalog;
const sky = rural.sky_catalog;
const ledger = rural.economy_ledger;
const intent = rural.economy_intent;
const Simulator = rural.economy_simulator.Simulator;
const Allocator = std.mem.Allocator;
const Args = std.json.ObjectMap;

fn id(byte: u8) records.types.Id {
    return @splat(byte);
}

const ctx: work.Context = .{
    .principal = .fixture_a,
    .store_id = id(1),
    .session = id(2),
    .now_ms = 100,
    .runtime_clock_floor = 100,
};
const grant_id = std.fmt.bytesToHex(id(3), .lower);
const job_id = std.fmt.bytesToHex(id(4), .lower);
const chunk_id = std.fmt.bytesToHex(id(5), .lower);
const entitlement_id = std.fmt.bytesToHex(id(6), .lower);
const attempt_id = std.fmt.bytesToHex(id(7), .lower);
const job_fields = ",\"job_id\":\"" ++ job_id ++ "\"";
const attempt_fields = job_fields ++ ",\"chunk_id\":\"" ++ chunk_id ++ "\",\"attempt_id\":\"" ++ attempt_id ++ "\"";
const admit_fields = job_fields ++ ",\"grant_id\":\"" ++ grant_id ++
    "\",\"expected_grant_revision\":\"1\",\"values\":[\"3\"],\"chunk_ids\":[\"" ++ chunk_id ++
    "\"],\"entitlement_ids\":[\"" ++ entitlement_id ++ "\"],\"quote_units\":\"100\"";

fn parseArgs(a: Allocator, json: []const u8) !Args {
    return (try std.json.parseFromSliceLeaky(std.json.Value, a, json, .{})).object;
}

fn commandArgs(a: Allocator, record: *const records.Record, fields: []const u8) !Args {
    return parseArgs(a, try std.fmt.allocPrint(a, "{{\"expected_revision\":\"{d}\"{s}}}", .{ record.revision, fields }));
}

fn applyWork(a: Allocator, record: *records.Record, context: work.Context, op: []const u8, args: Args) !void {
    const mutation = try work.plan(a, record, context, op, args, id(20));
    try testing.expectEqualStrings(records.key, mutation.put.key);
    record.* = try records.decode(a, mutation.put.value);
}

fn grantArgs(a: Allocator, record: *const records.Record, count: u64) !Args {
    const digest = std.fmt.bytesToHex(try records.types.vectorDigest(&.{3}), .lower);
    const endpoint = std.fmt.bytesToHex(id(8), .lower);
    const fields = try std.fmt.allocPrint(a, ",\"grant_id\":\"{s}\",\"source_revision\":\"1\",\"source_digest\":\"{s}\",\"purpose\":\"sum\"," ++
        "\"endpoint_id\":\"{s}\",\"values\":\"{d}\",\"quote_units\":\"100\",\"not_before_ms\":\"100\",\"expires_ms\":\"1000\"", .{ grant_id, digest, endpoint, count });
    return commandArgs(a, record, fields);
}

fn admitWork(a: Allocator, record: *records.Record) !void {
    try applyWork(a, record, ctx, "work_grant", try grantArgs(a, record, 1));
    try applyWork(a, record, ctx, "work_admit", try commandArgs(a, record, admit_fields));
}

fn expectCommandRefused(expected: anyerror, a: Allocator, record: *const records.Record, context: work.Context, op: []const u8, args: Args) !void {
    try testing.expectError(expected, work.authorize(a, record, context, op, args));
    try testing.expectError(expected, work.plan(a, record, context, op, args, id(21)));
}

fn expectQueryRefused(expected: anyerror, a: Allocator, record: *const records.Record, context: work.Context, args: Args) !void {
    try testing.expectError(expected, work.authorize(a, record, context, "work_get", args));
    try testing.expectError(expected, work.query(a, record, context, "work_get", args));
}

test "work operation classification is disjoint and covers every accepted name" {
    for ([_][]const u8{ "work_grant", "work_revoke", "work_admit", "work_lease", "work_unknown", "work_complete", "work_cancel" }) |op| {
        try testing.expect(work.isCommand(op));
        try testing.expect(!work.isQuery(op));
    }
    try testing.expect(work.isQuery("work_get"));
    try testing.expect(!work.isCommand("work_get"));
    for ([_][]const u8{ "", "work", "work_delete", "work_get\x00", "WORK_LEASE" }) |op| {
        try testing.expect(!work.isCommand(op));
        try testing.expect(!work.isQuery(op));
    }
}

test "work authorize plan and query refuse an unknown operation" {
    const a = testing.allocator;
    const record = try records.init(ctx.store_id, ctx.session, ctx.now_ms);
    try expectCommandRefused(error.UnsupportedOperation, a, &record, ctx, "work_delete", .{});
    try testing.expectError(error.UnsupportedOperation, work.query(a, &record, ctx, "work_delete", .{}));
}

test "work authorization requires policy authority for commands and job metadata" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var record = try records.init(ctx.store_id, ctx.session, ctx.now_ms);
    try admitWork(a, &record);

    const cancel = try commandArgs(a, &record, job_fields);
    try work.authorize(a, &record, ctx, "work_cancel", cancel);
    var caller = ctx;
    caller.principal = .fixture_b;
    try expectCommandRefused(error.Forbidden, a, &record, caller, "work_cancel", cancel);

    const get = try parseArgs(a, "{\"job_id\":\"" ++ job_id ++ "\"}");
    const result = try work.query(a, &record, caller, "work_get", get);
    try testing.expectEqualStrings(&job_id, result.object.get("job").?.object.get("job_id").?.string);
    caller.principal = .other;
    try expectQueryRefused(error.Forbidden, a, &record, caller, get);
}

test "work admission requires the named grant in the current record" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const without_grant = try records.init(ctx.store_id, ctx.session, ctx.now_ms);
    var with_grant = without_grant;
    try applyWork(a, &with_grant, ctx, "work_grant", try grantArgs(a, &with_grant, 1));
    try work.authorize(a, &with_grant, ctx, "work_admit", try commandArgs(a, &with_grant, admit_fields));
    try expectCommandRefused(error.UnknownGrant, a, &without_grant, ctx, "work_admit", try commandArgs(a, &without_grant, admit_fields));
}

test "work completion refuses a runtime claim at the lease deadline" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var record = try records.init(ctx.store_id, ctx.session, ctx.now_ms);
    try admitWork(a, &record);
    try applyWork(a, &record, ctx, "work_lease", try commandArgs(a, &record, attempt_fields ++ ",\"deadline_ms\":\"500\""));

    const digest = std.fmt.bytesToHex(try records.types.vectorDigest(&.{3}), .lower);
    const fields = try std.fmt.allocPrint(a, attempt_fields ++
        ",\"generation\":\"1\",\"source_digest\":\"{s}\",\"input_digest\":\"{s}\",\"value\":\"3\"", .{ digest, digest });
    const args = try commandArgs(a, &record, fields);
    var executor = ctx;
    executor.principal = .fixture_b;
    executor.now_ms = 499;
    _ = try work.plan(a, &record, executor, "work_complete", args, id(21));
    executor.now_ms = 500;
    try expectCommandRefused(error.LeaseExpired, a, &record, executor, "work_complete", args);
}

test "work_get refuses a missing record with a valid job ID" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const record = try records.init(ctx.store_id, ctx.session, ctx.now_ms);
    const args = try parseArgs(a, "{\"job_id\":\"" ++ job_id ++ "\"}");
    try expectQueryRefused(error.UnknownJob, a, &record, ctx, args);
}

test "work refuses missing and malformed identifiers at command and query entry points" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const record = try records.init(ctx.store_id, ctx.session, ctx.now_ms);
    try expectCommandRefused(error.InvalidRequest, a, &record, ctx, "work_cancel", .{});
    try expectQueryRefused(error.InvalidRequest, a, &record, ctx, .{});

    var get = try parseArgs(a, "{\"job_id\":\"" ++ job_id ++ "\"}");
    var cancel = try commandArgs(a, &record, job_fields);
    const oversized = "a" ** (64 * 1024);
    const with_nul = "a" ** 31 ++ "\x00";
    const invalid_utf8 = "a" ** 31 ++ "\xff";
    // Inject string values directly so the JSON parser cannot reject them first.
    for ([_][]const u8{ "", oversized, with_nul, invalid_utf8 }) |invalid| {
        get.getPtr("job_id").?.* = .{ .string = invalid };
        cancel.getPtr("job_id").?.* = .{ .string = invalid };
        try expectQueryRefused(error.InvalidRequest, a, &record, ctx, get);
        try expectCommandRefused(error.InvalidRequest, a, &record, ctx, "work_cancel", cancel);
    }
}

test "work grant refuses a u64 maximum resource amount" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const record = try records.init(ctx.store_id, ctx.session, ctx.now_ms);
    const args = try grantArgs(a, &record, std.math.maxInt(u64));
    try expectCommandRefused(error.ResourceLimit, a, &record, ctx, "work_grant", args);
}

fn applyCatalog(engine: *state.Engine, sequence: u8, mutations: []const state.Mutation) !void {
    const command: state.Command = .{ .batch = .{
        .branch_id = state.main_branch,
        .expected_head = sequence - 1,
        .mutations = mutations,
    } };
    var prepared = try engine.prepare(.{
        .receipt_epoch = engine.receipt_epochs.active,
        .context = engine.currentContext(),
        .request_id = id(sequence),
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
}

const VisitBudget = struct {
    left: usize,

    fn budget(self: *VisitBudget) rural.query_execute.Budget {
        return .{ .context = self, .checkpoint = checkpoint };
    }

    fn checkpoint(context: ?*anyopaque) !void {
        const self: *VisitBudget = @ptrCast(@alignCast(context.?));
        if (self.left == 0) return error.BudgetExhausted;
        self.left -= 1;
    }
};

test "catalog rejects a short visit budget and loads every entry at the exact cap" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var engine = try state.Engine.init(testing.allocator, .{ .max_receipts = 8 });
    defer engine.deinit();

    try applyCatalog(&engine, 1, &.{.{ .create = .{ .key = "control/profile", .value = state.profile_marker } }});
    var base_snapshot = try engine.snapshot(state.main_branch);
    defer base_snapshot.deinit();
    try testing.expectEqual(base_snapshot.count(), catalog.maxEntries(&base_snapshot));
    _ = try catalog.load(a, &base_snapshot, null);

    var mutations: std.ArrayList(state.Mutation) = .empty;
    try mutations.append(a, .{ .put = .{ .key = "control/profile", .value = rural.service_profile.configured_marker } });
    for (0..64) |index| {
        const name = try std.fmt.allocPrint(a, "sky-{d}", .{index});
        try mutations.appendSlice(a, &.{
            .{ .create = .{ .key = try sky.sourceKey(a, name), .value = try sky.encodeSource(a, .{ .source_id = name, .island_id = "island" }) } },
            .{ .create = .{ .key = try sky.metricKey(a, name, 1), .value = try sky.encodeMetric(a, .{ .id = name, .version = 1, .source_metric = name, .aggregation = .count }) } },
        });
    }
    try applyCatalog(&engine, 2, mutations.items);
    var sky_snapshot = try engine.snapshot(state.main_branch);
    defer sky_snapshot.deinit();

    mutations.clearRetainingCapacity();
    try mutations.appendSlice(a, &.{
        .{ .put = .{ .key = "control/profile", .value = catalog.intent_marker } },
        .{ .create = .{ .key = catalog.intent_key, .value = catalog.intent_value } },
    });
    var terms = try rural.intent_mandate.Mandate.init("fixture-a", catalog.shared_scope, 1, 100);
    terms.permitted_actions = "test_credit_transfer";
    terms.permitted_evidence = "compass_summary";
    terms.resource_ceiling = 1;
    for (0..64) |index| {
        const mandate: rural.intent_records.MandateRecord = .{ .id = id(@intCast(index + 1)), .compass_id = id(90), .value = terms };
        try mutations.append(a, .{ .create = .{
            .key = try rural.intent_records.mandateKey(a, mandate.id),
            .value = try rural.intent_consent.encode(a, .{ .kind = .shared, .mandate = mandate }),
        } });
    }
    try applyCatalog(&engine, 3, mutations.items);
    {
        var intent_snapshot = try engine.snapshot(state.main_branch);
        defer intent_snapshot.deinit();
        try testing.expectEqual(intent_snapshot.count(), catalog.maxEntries(&intent_snapshot));
        const intent_only = try catalog.load(a, &intent_snapshot, null);
        try testing.expect(intent_only.intent_enabled);
        try testing.expect(!intent_only.wallet_enabled);
    }
    try applyCatalog(&engine, 4, &.{
        .{ .put = .{ .key = "control/profile", .value = catalog.wallet_marker } },
        .{ .create = .{ .key = rural.economy_records.key, .value = try rural.economy_records.encode(a, try rural.economy_records.init()) } },
    });
    var wallet_snapshot = try engine.snapshot(state.main_branch);
    defer wallet_snapshot.deinit();

    const sky_only = try catalog.load(a, &sky_snapshot, null);
    try testing.expect(!sky_only.intent_enabled);
    try testing.expect(!sky_only.wallet_enabled);
    try testing.expectEqual(@as(usize, 129), sky_snapshot.count());
    try testing.expectEqual(sky_snapshot.count(), catalog.maxEntries(&sky_snapshot));

    try testing.expectEqual(@as(usize, 195), wallet_snapshot.count());
    try testing.expectEqual(wallet_snapshot.count(), catalog.maxEntries(&wallet_snapshot));
    var exact: VisitBudget = .{ .left = wallet_snapshot.count() };
    const wallet = try catalog.load(a, &wallet_snapshot, exact.budget());
    try testing.expectEqual(@as(usize, 0), exact.left);
    try testing.expect(wallet.intent_enabled);
    try testing.expect(wallet.wallet_enabled);
    try testing.expectEqual(@as(usize, 64), wallet.sky.sources.count);
    try testing.expectEqual(@as(usize, 64), wallet.sky.metrics.count);

    var short: VisitBudget = .{ .left = wallet_snapshot.count() - 1 };
    try testing.expectError(error.BudgetExhausted, catalog.load(a, &wallet_snapshot, short.budget()));
    try testing.expectEqual(@as(usize, 0), short.left);

    try applyCatalog(&engine, 5, &.{.{ .create = .{ .key = "control/extra", .value = "extra" } }});
    var oversized = try engine.snapshot(state.main_branch);
    defer oversized.deinit();
    try testing.expectEqual(catalog.maxEntries(&oversized) + 1, oversized.count());
    var unspent: VisitBudget = .{ .left = oversized.count() };
    try testing.expectError(error.InvalidCatalog, catalog.load(a, &oversized, unspent.budget()));
    try testing.expectEqual(oversized.count(), unspent.left);
}

const branch = ledger.control_branch_id;
const payer = "garden";
const issuer = "fixture-issuer";
const intent_id = "garden-intent";
const operation_id = "garden-effect";

fn bookWithBalances(payer_balance: i64, issuer_balance: i64) !ledger.Ledger {
    var book: ledger.Ledger = .{};
    try book.addAccount(payer, payer_balance);
    try book.addAccount(issuer, issuer_balance);
    return book;
}

fn expectBook(expected: *const ledger.Ledger, actual: *const ledger.Ledger) !void {
    try testing.expectEqualSlices(ledger.Account, expected.accounts[0..expected.account_count], actual.accounts[0..actual.account_count]);
    try testing.expectEqualSlices(ledger.Posting, expected.postings[0..expected.posting_count], actual.postings[0..actual.posting_count]);
}

test "simulator success captures once and retries replay the receipt" {
    var book = try bookWithBalances(1000, 0);
    var store: intent.Store = .{};
    _ = try store.reserve(&book, branch, intent_id, payer, issuer, 800);
    const receipt = (try Simulator.dispatch(&store, &book, branch, true, operation_id, intent_id, .success)).?;
    try testing.expectEqual(intent.Status.confirmed, receipt.status);
    try testing.expectEqual(@as(i64, 800), receipt.amount);
    try testing.expectEqual(@as(i64, 200), book.find(payer).?.balance);
    try testing.expectEqual(@as(i64, 0), book.find(payer).?.held);
    try testing.expectEqual(@as(i64, 800), book.find(issuer).?.balance);
    try testing.expectEqual(@as(usize, 1), book.posting_count);

    const committed = book;
    const retry = (try Simulator.dispatch(&store, &book, branch, true, operation_id, intent_id, .success)).?;
    try testing.expectEqualDeep(receipt, retry);
    try expectBook(&committed, &book);
    try testing.expectEqual(@as(usize, 1), store.receipt_count);
}

test "simulator rejection releases the hold without posting a transfer" {
    var book = try bookWithBalances(1000, 0);
    const before = book;
    var store: intent.Store = .{};
    _ = try store.reserve(&book, branch, intent_id, payer, issuer, 800);
    const receipt = (try Simulator.dispatch(&store, &book, branch, true, operation_id, intent_id, .rejection)).?;
    try testing.expectEqual(intent.Status.rejected, receipt.status);
    try testing.expectEqual(intent.Status.rejected, try Simulator.reconcile(&store, intent_id));
    try expectBook(&before, &book);
}

test "simulator reconciliation repeatedly observes a committed effect after a lost reply" {
    var book = try bookWithBalances(1000, 0);
    var store: intent.Store = .{};
    _ = try store.reserve(&book, branch, intent_id, payer, issuer, 800);
    // Commit the effect, then model delivery of the same operation's reply failing.
    const receipt = (try Simulator.dispatch(&store, &book, branch, true, operation_id, intent_id, .success)).?;
    const committed = book;
    try testing.expect((try Simulator.dispatch(&store, &book, branch, true, operation_id, intent_id, .lost_reply)) == null);
    for (0..2) |_| {
        try testing.expectEqual(intent.Status.confirmed, try Simulator.reconcile(&store, intent_id));
        try testing.expectEqual(@as(i64, 800), store.find(intent_id).?.captured);
        try testing.expectEqual(@as(usize, 1), store.receipt_count);
        try testing.expectEqual(@as(usize, 1), book.posting_count);
        try expectBook(&committed, &book);
    }
    try testing.expectError(error.AuthorityRecheckFailed, Simulator.dispatch(&store, &book, branch, false, operation_id, intent_id, .success));
    const retry = (try Simulator.dispatch(&store, &book, branch, true, operation_id, intent_id, .success)).?;
    try testing.expectEqualDeep(receipt, retry);
    try testing.expectEqual(@as(usize, 1), store.receipt_count);
    try expectBook(&committed, &book);
}

test "simulator unresolved lost reply keeps its hold and stale authority cannot dispatch" {
    var book = try bookWithBalances(1000, 0);
    var store: intent.Store = .{};
    _ = try store.reserve(&book, branch, intent_id, payer, issuer, 800);
    const held = book;
    try testing.expect((try Simulator.dispatch(&store, &book, branch, true, operation_id, intent_id, .lost_reply)) == null);
    for ([_]rural.economy_simulator.Outcome{ .success, .rejection, .lost_reply }) |outcome| {
        try testing.expectError(error.AuthorityRecheckFailed, Simulator.dispatch(&store, &book, branch, false, operation_id, intent_id, outcome));
    }
    try testing.expectEqual(intent.Status.unknown, try Simulator.reconcile(&store, intent_id));
    try testing.expectEqual(@as(usize, 0), store.receipt_count);
    try expectBook(&held, &book);
}

test "simulator refuses capture overflow at the signed amount ceiling atomically" {
    const max_amount = std.math.maxInt(i64);
    var book = try bookWithBalances(max_amount, 1);
    var store: intent.Store = .{};
    _ = try store.reserve(&book, branch, intent_id, payer, issuer, max_amount);
    const held = book;

    try testing.expectError(error.Overflow, Simulator.dispatch(&store, &book, branch, true, operation_id, intent_id, .success));
    try expectBook(&held, &book);
    try testing.expectEqual(intent.Status.pending, try Simulator.reconcile(&store, intent_id));
    try testing.expectEqual(@as(i64, 0), store.find(intent_id).?.captured);
    try testing.expectEqual(@as(usize, 0), store.receipt_count);
}

test "wallet refuses a persisted posting amount at the u64 maximum" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const wallet_records = rural.economy_records;
    const encoded = try wallet_records.encode(a, try wallet_records.init());
    _ = try wallet_records.decode(a, encoded);
    const wallet = try parseArgs(a, encoded);
    const postings = wallet.get("postings").?.array.items;
    postings[0].object.getPtr("amount").?.* = .{
        .string = std.fmt.comptimePrint("{d}", .{std.math.maxInt(u64)}),
    };
    const oversized = try std.json.Stringify.valueAlloc(a, std.json.Value{ .object = wallet }, .{});
    try testing.expectError(error.InvalidWalletRecord, wallet_records.decode(a, oversized));
}
