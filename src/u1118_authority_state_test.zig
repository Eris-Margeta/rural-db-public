const std = @import("std");
const rural = @import("rural");
const testing = std.testing;
const state = rural.state_engine;
const compass = rural.intent_compass;
const Mandate = rural.intent_mandate.Mandate;
const consent = rural.intent_consent;
const records = rural.intent_records;
const wallet_records = rural.economy_records;
const catalog = rural.control_catalog;
const wallet = rural.service_wallet;
const proposals = rural.service_proposals;
const mandates = rural.service_mandates;

const A = std.mem.Allocator;
const Args = std.json.ObjectMap;
const Value = std.json.Value;
const owner = "fixture-a";
const peer = "fixture-b";
const session = [_]u8{7} ** 16;
const request = [_]u8{9} ** 16;
const expiry = 100;
const transfer = "test_credit_transfer";
const task = "local_task_create";
const mandate_hex = "02020202020202020202020202020202";
const item_hex = "03030303030303030303030303030303";
const second_hex = "04040404040404040404040404040404";
const view_json = "{\"id\":\"" ++ mandate_hex ++ "\",\"view\":\"personal\"}";
const list_json = "{\"view\":\"personal\"}";
const compare_json =
    \\{"compass_id":"01010101010101010101010101010101","expected_compass_revision":"1",
    \\ "plans":[{"name":"Rest","cost":"Time","benefit":"Care","unknown":"Recovery"},
    \\          {"name":"Walk","cost":"Energy","benefit":"Air","unknown":"Weather"}]}
;

// An Engine snapshot and batch-publication fixture,
// with separate engines for the main and control snapshots.
const World = struct {
    arena: std.heap.ArenaAllocator,
    main: state.Engine,
    control: state.Engine,

    fn init() !World {
        var main = try state.Engine.init(testing.allocator, .{});
        const control = state.Engine.init(testing.allocator, .{}) catch |err| {
            main.deinit();
            return err;
        };
        var w: World = .{
            .arena = .init(testing.allocator),
            .main = main,
            .control = control,
        };
        errdefer w.deinit();
        const c = try fixtureCompass();
        try put(&w.main, try records.compassKey(w.a(), c.id), try records.encodeCompass(w.a(), c));
        try commit(&w.control, &.{
            .{ .put = .{ .key = "control/profile", .value = catalog.wallet_marker } },
            .{ .put = .{ .key = catalog.intent_key, .value = catalog.intent_value } },
            .{ .put = .{ .key = wallet_records.key, .value = try wallet_records.encode(w.a(), try wallet_records.init()) } },
        });
        return w;
    }

    fn deinit(w: *World) void {
        w.control.deinit();
        w.main.deinit();
        w.arena.deinit();
    }

    fn a(w: *World) A {
        return w.arena.allocator();
    }

    fn args(w: *World, raw: []const u8) !Args {
        return (try std.json.parseFromSliceLeaky(Value, w.a(), raw, .{})).object;
    }

    fn createArgs(w: *World, record: consent.Record) !Args {
        const raw = try consent.encode(w.a(), record);
        return w.args(try std.fmt.allocPrint(w.a(), "{{\"record\":{s}}}", .{raw}));
    }

    fn call(w: *World, comptime service: type, op: []const u8, principal: []const u8, arguments: Args, now: u64) !void {
        var control = try w.control.snapshot(1);
        defer control.deinit();
        var main = try w.main.snapshot(1);
        defer main.deinit();
        if (service == wallet) {
            const mutation = try wallet.plan(w.a(), &control, &main, principal, op, arguments, now, session, request);
            try commit(&w.control, &.{mutation});
        } else if (service == proposals) {
            try commit(&w.control, try proposals.plan(w.a(), &control, &main, principal, op, arguments, now, session));
        } else {
            const mutation = try mandates.plan(w.a(), &control, &main, principal, op, arguments, now);
            try commit(&w.control, &.{mutation});
        }
    }
};

fn commit(engine: *state.Engine, mutations: []const state.Mutation) !void {
    var snapshot = try engine.snapshot(1);
    defer snapshot.deinit();
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = snapshot.head, .mutations = mutations } };
    var id: [16]u8 = .{0} ** 16;
    std.mem.writeInt(u64, id[0..8], snapshot.head + 1, .little);
    var prepared = try engine.prepare(.{
        .receipt_epoch = engine.receipt_epochs.active,
        .context = engine.currentContext(),
        .request_id = id,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    });
    defer prepared.deinit();
    _ = try engine.commit(&prepared);
}

fn put(engine: *state.Engine, key: []const u8, value: []const u8) !void {
    try commit(engine, &.{.{ .put = .{ .key = key, .value = value } }});
}

fn fixtureCompass() !records.CompassRecord {
    var c = try compass.Compass.init(owner, consent.shared_scope);
    try c.addPriority(.{ .name = "rest", .definition = "rest", .desired_outcome = "rest", .preferred_tradeoff = "time", .hard_boundary = "consent", .value = .unmeasured });
    c.revision = 1;
    c.disclosure = .shared_fragment;
    return .{ .id = .{1} ** 16, .value = c };
}

fn grant(kind: consent.Kind, action: []const u8, ceiling: u64) !consent.Record {
    var m = try Mandate.init(owner, consent.shared_scope, 1, expiry);
    m.permitted_actions = action;
    m.permitted_evidence = "compass_summary";
    m.resource_ceiling = ceiling;
    m.participants[0] = owner;
    m.participant_count = 1;
    return .{ .kind = kind, .mandate = .{ .id = .{2} ** 16, .compass_id = .{1} ** 16, .value = m } };
}

fn revisionArgs(w: *World, id: []const u8, revision: u64) !Args {
    return w.args(try std.fmt.allocPrint(w.a(), "{{\"id\":\"{s}\",\"expected_revision\":\"{d}\"}}", .{ id, revision }));
}

fn reserveArgs(w: *World, id: []const u8, revision: u64, mandate_revision: u64, amount: u64) !Args {
    return w.args(try std.fmt.allocPrint(w.a(),
        \\{{"id":"{s}","mandate_id":"{s}","expected_revision":"{d}",
        \\ "expected_mandate_revision":"{d}","amount":"{d}"}}
    , .{ id, mandate_hex, revision, mandate_revision, amount }));
}

fn prepareArgs(w: *World, id: []const u8, mandate_revision: u64) !Args {
    return w.args(try std.fmt.allocPrint(w.a(),
        \\{{"id":"{s}","mandate_id":"{s}","expected_mandate_revision":"{d}","title":"Rest","rationale":"Preserve care"}}
    , .{ id, mandate_hex, mandate_revision }));
}

fn amountArgs(w: *World, revision: u64) !Args {
    var args = try revisionArgs(w, item_hex, revision);
    try args.put(w.a(), "amount", .{ .string = "1" });
    return args;
}

const Operation = struct {
    name: []const u8,
    args: Args,
    command: bool = true,
};

fn authorize(comptime service: type, a: A, control: *const state.Snapshot, main: *const state.Snapshot, who: []const u8, op: []const u8, args: Args) !void {
    if (service == wallet) return wallet.authorize(a, control, who, op, args);
    return service.authorize(a, control, main, who, op, args);
}

fn query(comptime service: type, a: A, control: *const state.Snapshot, main: *const state.Snapshot, who: []const u8, op: []const u8, args: Args) !Value {
    if (service == wallet) return wallet.query(a, control, who, op, args, session, null);
    if (service == proposals) return proposals.query(a, control, main, who, op, args, session, null);
    return mandates.query(a, control, main, who, op, args, 1, null);
}

fn expectOperationPartition(comptime service: type, w: *World, operations: []const Operation) !void {
    var control = try w.control.snapshot(1);
    defer control.deinit();
    var main = try w.main.snapshot(1);
    defer main.deinit();
    for (operations) |op| {
        errdefer std.debug.print("operation {s}\n", .{op.name});
        try testing.expectEqual(op.command, service.isCommand(op.name));
        try testing.expectEqual(!op.command, service.isQuery(op.name));
        try authorize(service, w.a(), &control, &main, owner, op.name, op.args);
        if (op.command) {
            try testing.expectError(error.UnsupportedOperation, query(service, w.a(), &control, &main, owner, op.name, op.args));
        } else {
            _ = try query(service, w.a(), &control, &main, owner, op.name, op.args);
            try testing.expectError(error.UnsupportedOperation, w.call(service, op.name, owner, op.args, 1));
        }
    }
}

test "authority operations partition the admitted wallet commands and queries" {
    var w = try World.init();
    defer w.deinit();
    try w.call(mandates, "mandate_create", owner, try w.createArgs(try grant(.personal, transfer, 8)), 1);
    try w.call(wallet, "wallet_reserve", owner, try reserveArgs(&w, item_hex, 1, 1, 2), 1);
    const amount = try amountArgs(&w, 2);
    const revision = try revisionArgs(&w, item_hex, 2);
    var reconcile = try revisionArgs(&w, item_hex, 2);
    try reconcile.put(w.a(), "resolution", .{ .string = "no_additional_effect" });
    try expectOperationPartition(wallet, &w, &.{
        .{ .name = "wallet_reserve", .args = try reserveArgs(&w, second_hex, 2, 1, 1) },
        .{ .name = "wallet_capture", .args = amount },
        .{ .name = "wallet_release", .args = amount },
        .{ .name = "wallet_unknown", .args = revision },
        .{ .name = "wallet_reconcile", .args = reconcile },
        .{ .name = "wallet_get", .args = .{}, .command = false },
    });
}

test "authority operations partition the admitted proposal and mandate commands and queries" {
    var w = try World.init();
    defer w.deinit();
    try put(&w.control, "control/profile", catalog.proposal_marker);
    const create = try w.createArgs(try grant(.personal, task, 2));
    try w.call(mandates, "mandate_create", owner, create, 1);
    const mandate_revision = try revisionArgs(&w, mandate_hex, 1);
    try expectOperationPartition(mandates, &w, &.{
        .{ .name = "mandate_create", .args = create },
        .{ .name = "mandate_consent", .args = mandate_revision },
        .{ .name = "mandate_revoke", .args = mandate_revision },
        .{ .name = "mandate_retire", .args = mandate_revision },
        .{ .name = "mandate_get", .args = try w.args(view_json), .command = false },
        .{ .name = "mandate_list", .args = try w.args(list_json), .command = false },
    });
    try w.call(proposals, "proposal_prepare", owner, try prepareArgs(&w, item_hex, 1), 1);
    const revision = try revisionArgs(&w, item_hex, 1);
    try expectOperationPartition(proposals, &w, &.{
        .{ .name = "proposal_prepare", .args = try prepareArgs(&w, second_hex, 1) },
        .{ .name = "proposal_apply", .args = revision },
        .{ .name = "proposal_cancel", .args = revision },
        .{ .name = "proposal_reconcile", .args = revision },
        .{ .name = "proposal_get", .args = try w.args("{\"id\":\"" ++ item_hex ++ "\"}"), .command = false },
        .{ .name = "proposal_list", .args = .{}, .command = false },
        .{ .name = "task_list", .args = .{}, .command = false },
        .{ .name = "plan_compare", .args = try w.args(compare_json), .command = false },
    });
}

test "each command refuses when control lacks its grant or target" {
    var w = try World.init();
    defer w.deinit();
    const revision = try revisionArgs(&w, item_hex, 1);
    const amount = try amountArgs(&w, 1);
    var reconcile = try revisionArgs(&w, item_hex, 1);
    try reconcile.put(w.a(), "resolution", .{ .string = "no_additional_effect" });
    const task_draft = try w.createArgs(try grant(.personal, task, 1));
    var before = try w.control.snapshot(1);
    defer before.deinit();
    var main = try w.main.snapshot(1);
    defer main.deinit();

    for ([_]Operation{
        .{ .name = "wallet_reserve", .args = try reserveArgs(&w, item_hex, 1, 1, 1) },
        .{ .name = "wallet_capture", .args = amount },
        .{ .name = "wallet_release", .args = amount },
        .{ .name = "wallet_unknown", .args = revision },
        .{ .name = "wallet_reconcile", .args = reconcile },
    }) |op| {
        errdefer std.debug.print("operation {s}\n", .{op.name});
        try testing.expectError(error.Forbidden, wallet.authorize(w.a(), &before, owner, op.name, op.args));
        try testing.expectError(error.Forbidden, w.call(wallet, op.name, owner, op.args, 1));
    }
    for ([_]Operation{
        .{ .name = "proposal_prepare", .args = try prepareArgs(&w, item_hex, 1) },
        .{ .name = "proposal_apply", .args = revision },
        .{ .name = "proposal_cancel", .args = revision },
        .{ .name = "proposal_reconcile", .args = revision },
    }) |op| {
        errdefer std.debug.print("operation {s}\n", .{op.name});
        try testing.expectError(error.Forbidden, proposals.authorize(w.a(), &before, &main, owner, op.name, op.args));
        try testing.expectError(error.Forbidden, w.call(proposals, op.name, owner, op.args, 1));
    }
    for ([_][]const u8{ "mandate_consent", "mandate_revoke", "mandate_retire" }) |op| {
        errdefer std.debug.print("operation {s}\n", .{op});
        const args = try revisionArgs(&w, mandate_hex, 1);
        try testing.expectError(error.Forbidden, mandates.authorize(w.a(), &before, &main, owner, op, args));
        try testing.expectError(error.Forbidden, w.call(mandates, op, owner, args, 1));
    }
    // An owner can submit a well-formed task grant, but the wallet-only profile cannot admit it.
    try mandates.authorize(w.a(), &before, &main, owner, "mandate_create", task_draft);
    try testing.expectError(error.Forbidden, w.call(mandates, "mandate_create", owner, task_draft, 1));

    var after = try w.control.snapshot(1);
    defer after.deinit();
    try testing.expectEqual(before.head, after.head);
    try testing.expectEqual(before.count(), after.count());
}

test "fixture membership alone grants no authority over another fixture's records" {
    var w = try World.init();
    defer w.deinit();
    const create = try w.createArgs(try grant(.personal, transfer, 8));
    try testing.expectError(error.Forbidden, w.call(mandates, "mandate_create", peer, create, 1));
    try w.call(mandates, "mandate_create", owner, create, 1);
    const reserve = try reserveArgs(&w, item_hex, 1, 1, 2);
    try w.call(wallet, "wallet_reserve", owner, reserve, 1);
    var control = try w.control.snapshot(1);
    defer control.deinit();
    var main = try w.main.snapshot(1);
    defer main.deinit();
    const mandate_revision = try revisionArgs(&w, mandate_hex, 1);
    try testing.expectError(error.Forbidden, mandates.authorize(w.a(), &control, &main, peer, "mandate_revoke", mandate_revision));
    try testing.expectError(error.Forbidden, mandates.query(w.a(), &control, &main, peer, "mandate_get", try w.args(view_json), 1, null));

    const capture = try amountArgs(&w, 2);
    try testing.expectError(error.Forbidden, wallet.authorize(w.a(), &control, peer, "wallet_reserve", reserve));
    try testing.expectError(error.Forbidden, wallet.authorize(w.a(), &control, peer, "wallet_capture", capture));
    try testing.expectError(error.Forbidden, w.call(wallet, "wallet_capture", peer, capture, 1));
    const peer_wallet = try wallet.query(w.a(), &control, peer, "wallet_get", .{}, session, null);
    try testing.expectEqual(@as(usize, 0), peer_wallet.object.get("intents").?.array.items.len);

    const prepare = try prepareArgs(&w, second_hex, 1);
    try testing.expectError(error.Forbidden, proposals.authorize(w.a(), &control, &main, peer, "proposal_prepare", prepare));
    try testing.expectError(error.Forbidden, w.call(proposals, "proposal_prepare", peer, prepare, 1));
    try testing.expectError(error.Forbidden, proposals.query(w.a(), &control, &main, peer, "plan_compare", try w.args(compare_json), session, null));
}

test "wallet reserves exactly the cumulative grant and refuses one credit more" {
    var w = try World.init();
    defer w.deinit();
    try w.call(mandates, "mandate_create", owner, try w.createArgs(try grant(.personal, transfer, 8)), 1);
    try w.call(wallet, "wallet_reserve", owner, try reserveArgs(&w, item_hex, 1, 1, 3), 1);
    try testing.expectError(error.LimitExceeded, w.call(wallet, "wallet_reserve", owner, try reserveArgs(&w, second_hex, 2, 1, 6), 1));
    try w.call(wallet, "wallet_reserve", owner, try reserveArgs(&w, second_hex, 2, 1, 5), 1);

    var control = try w.control.snapshot(1);
    defer control.deinit();
    const view = try wallet.query(w.a(), &control, owner, "wallet_get", .{}, session, null);
    try testing.expectEqualStrings("8", view.object.get("account").?.object.get("held").?.string);
    try testing.expectEqual(@as(usize, 2), view.object.get("intents").?.array.items.len);
}

test "wallet reserve and capture refuse at the mandate expiry instant" {
    var w = try World.init();
    defer w.deinit();
    try w.call(mandates, "mandate_create", owner, try w.createArgs(try grant(.personal, transfer, 8)), 1);
    try w.call(wallet, "wallet_reserve", owner, try reserveArgs(&w, item_hex, 1, 1, 3), expiry - 1);
    try testing.expectError(error.MandateUnavailable, w.call(wallet, "wallet_reserve", owner, try reserveArgs(&w, second_hex, 2, 1, 1), expiry));
    try testing.expectError(error.MandateUnavailable, w.call(wallet, "wallet_capture", owner, try amountArgs(&w, 2), expiry));
    try testing.expectError(error.MandateUnavailable, w.call(mandates, "mandate_consent", owner, try revisionArgs(&w, mandate_hex, 1), expiry));

    var control = try w.control.snapshot(1);
    defer control.deinit();
    var main = try w.main.snapshot(1);
    defer main.deinit();
    const view = try w.args(view_json);
    const before = try mandates.query(w.a(), &control, &main, owner, "mandate_get", view, expiry - 1, null);
    const after = try mandates.query(w.a(), &control, &main, owner, "mandate_get", view, expiry, null);
    try testing.expect(before.object.get("eligible").?.bool);
    try testing.expect(!after.object.get("eligible").?.bool);
}

test "shared consent must be complete at use and withdrawal invalidates reserved work" {
    var w = try World.init();
    defer w.deinit();
    try w.call(mandates, "mandate_create", owner, try w.createArgs(try grant(.shared, transfer, 8)), 1);
    try testing.expectError(error.MandateUnavailable, w.call(wallet, "wallet_reserve", owner, try reserveArgs(&w, item_hex, 1, 1, 3), 2));
    try w.call(mandates, "mandate_consent", peer, try revisionArgs(&w, mandate_hex, 1), 2);
    try w.call(wallet, "wallet_reserve", owner, try reserveArgs(&w, item_hex, 1, 2, 3), 2);
    try w.call(mandates, "mandate_revoke", peer, try revisionArgs(&w, mandate_hex, 2), 3);
    try testing.expectError(error.MandateUnavailable, w.call(wallet, "wallet_reserve", owner, try reserveArgs(&w, second_hex, 2, 3, 1), 3));
    try testing.expectError(error.MandateUnavailable, w.call(wallet, "wallet_capture", owner, try amountArgs(&w, 2), 3));

    var control = try w.control.snapshot(1);
    defer control.deinit();
    var main = try w.main.snapshot(1);
    defer main.deinit();
    const view = try mandates.query(w.a(), &control, &main, owner, "mandate_get", try w.args(view_json), 3, null);
    try testing.expect(!view.object.get("complete").?.bool);
    try testing.expect(!view.object.get("eligible").?.bool);

    try w.call(mandates, "mandate_revoke", owner, try revisionArgs(&w, mandate_hex, 3), 4);
    try testing.expectError(error.MandateUnavailable, w.call(mandates, "mandate_consent", peer, try revisionArgs(&w, mandate_hex, 4), 5));
    try testing.expectError(error.MandateUnavailable, w.call(wallet, "wallet_reserve", owner, try reserveArgs(&w, second_hex, 2, 4, 1), 5));
}

test "mandates enforce declared scope and action ceilings at admission and use" {
    var w = try World.init();
    defer w.deinit();
    const c = (try fixtureCompass()).value;
    const exact = try grant(.personal, transfer, 1_000_000_000);
    try testing.expect(exact.mandate.value.permits(&c, transfer, expiry - 1));
    try testing.expect(consent.eligible(exact, &c, expiry - 1));
    try testing.expect(!consent.eligibleAction(exact, &c, expiry - 1, task));
    try w.call(mandates, "mandate_create", owner, try w.createArgs(exact), 1);

    var excessive = exact;
    excessive.mandate.value.resource_ceiling += 1;
    try testing.expect(!consent.eligible(excessive, &c, 1));
    try testing.expectError(error.InvalidConsentRecord, consent.encode(w.a(), excessive));

    var scoped = exact;
    scoped.mandate.id = .{4} ** 16;
    scoped.mandate.value.scope_id = consent.shared_scope ++ "x";
    try testing.expect(!scoped.mandate.value.permits(&c, transfer, 1));
    try testing.expectError(error.MandateUnavailable, w.call(mandates, "mandate_create", owner, try w.createArgs(scoped), 1));

    const task_exact = try grant(.personal, task, 64);
    try testing.expect(consent.eligibleAction(task_exact, &c, 1, task));
    excessive = task_exact;
    excessive.mandate.value.resource_ceiling += 1;
    try testing.expect(!consent.eligibleAction(excessive, &c, 1, task));
    try testing.expectError(error.InvalidConsentRecord, consent.encode(w.a(), excessive));
}

test "proposals apply once, and cancellation or grant expiry prevents application" {
    var w = try World.init();
    defer w.deinit();
    try put(&w.control, "control/profile", catalog.proposal_marker);
    try w.call(mandates, "mandate_create", owner, try w.createArgs(try grant(.personal, task, 2)), 1);
    try w.call(proposals, "proposal_prepare", owner, try prepareArgs(&w, item_hex, 1), 1);
    try w.call(proposals, "proposal_prepare", owner, try prepareArgs(&w, second_hex, 1), 1);
    const first = try revisionArgs(&w, item_hex, 1);
    const second = try revisionArgs(&w, second_hex, 1);

    var pending = try w.control.snapshot(1);
    defer pending.deinit();
    var main = try w.main.snapshot(1);
    defer main.deinit();
    const first_view = try w.args("{\"id\":\"" ++ item_hex ++ "\"}");
    const second_view = try w.args("{\"id\":\"" ++ second_hex ++ "\"}");
    try testing.expectError(error.Forbidden, proposals.authorize(w.a(), &pending, &main, peer, "proposal_apply", first));
    try testing.expectError(error.Forbidden, proposals.query(w.a(), &pending, &main, peer, "proposal_get", first_view, session, null));
    const foreign_list = try proposals.query(w.a(), &pending, &main, peer, "proposal_list", .{}, session, null);
    try testing.expectEqual(@as(usize, 0), foreign_list.array.items.len);
    try expectProposalStatus(&w, &pending, &main, second_view, "pending");

    try w.call(proposals, "proposal_apply", owner, first, expiry - 1);
    try testing.expectError(error.IdempotencyConflict, w.call(proposals, "proposal_apply", owner, try revisionArgs(&w, item_hex, 2), expiry - 1));
    try testing.expectError(error.NoChanges, w.call(proposals, "proposal_cancel", owner, try revisionArgs(&w, item_hex, 2), expiry - 1));
    try testing.expectError(error.ProposalUnauthorized, w.call(proposals, "proposal_apply", owner, second, expiry));
    try w.call(proposals, "proposal_cancel", owner, second, expiry);
    try testing.expectError(error.IdempotencyConflict, w.call(proposals, "proposal_apply", owner, try revisionArgs(&w, second_hex, 2), expiry));

    var final = try w.control.snapshot(1);
    defer final.deinit();
    try expectProposalStatus(&w, &final, &main, first_view, "applied");
    try expectProposalStatus(&w, &final, &main, second_view, "cancelled");
    const tasks = try proposals.query(w.a(), &final, &main, owner, "task_list", .{}, session, null);
    try testing.expectEqual(@as(usize, 1), tasks.array.items.len);
    try testing.expectEqualStrings(item_hex, tasks.array.items[0].object.get("proposal_id").?.string);
}

fn expectProposalStatus(w: *World, control: *const state.Snapshot, main: *const state.Snapshot, args: Args, status: []const u8) !void {
    const view = try proposals.query(w.a(), control, main, owner, "proposal_get", args, session, null);
    try testing.expectEqualStrings(status, view.object.get("record").?.object.get("status").?.string);
}

test "proposal allowance admits its last slot and refuses one more" {
    var w = try World.init();
    defer w.deinit();
    try put(&w.control, "control/profile", catalog.proposal_marker);
    try w.call(mandates, "mandate_create", owner, try w.createArgs(try grant(.personal, task, 1)), 1);
    try w.call(proposals, "proposal_prepare", owner, try prepareArgs(&w, item_hex, 1), 1);
    try testing.expectError(error.LimitExceeded, w.call(proposals, "proposal_prepare", owner, try prepareArgs(&w, second_hex, 1), 1));
}

test "an owned proposal cannot be applied after consent withdrawal or grant removal" {
    var w = try World.init();
    defer w.deinit();
    try put(&w.control, "control/profile", catalog.proposal_marker);
    try w.call(mandates, "mandate_create", owner, try w.createArgs(try grant(.shared, task, 2)), 1);
    try w.call(mandates, "mandate_consent", peer, try revisionArgs(&w, mandate_hex, 1), 2);
    try w.call(proposals, "proposal_prepare", owner, try prepareArgs(&w, item_hex, 2), 2);
    try w.call(mandates, "mandate_revoke", peer, try revisionArgs(&w, mandate_hex, 2), 3);
    const apply = try revisionArgs(&w, item_hex, 1);
    try testing.expectError(error.ProposalUnauthorized, w.call(proposals, "proposal_apply", owner, apply, 3));
    try testing.expectError(error.ProposalUnauthorized, w.call(proposals, "proposal_prepare", owner, try prepareArgs(&w, second_hex, 3), 3));
    try commit(&w.control, &.{.{ .delete = try records.mandateKey(w.a(), .{2} ** 16) }});
    try testing.expectError(error.Forbidden, w.call(proposals, "proposal_apply", owner, apply, 3));
}

test "unrecognized and hostile principal or operation bytes fail closed" {
    var w = try World.init();
    defer w.deinit();
    try w.call(mandates, "mandate_create", owner, try w.createArgs(try grant(.personal, transfer, 8)), 1);
    var control = try w.control.snapshot(1);
    defer control.deinit();
    var main = try w.main.snapshot(1);
    defer main.deinit();

    const seed = testing.random_seed;
    var prng = std.Random.DefaultPrng.init(seed);
    const random = prng.random();
    const oversized = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(oversized);
    for (oversized) |*byte| byte.* = random.intRangeAtMost(u8, 'a', 'z');
    const hostile_principals = [_][]const u8{ "stranger", "", oversized, owner ++ "\x00", owner ++ "\xff" };
    const hostile_ops = [_][]const u8{ "unrecognized_operation", "", oversized };
    const view = try w.args(list_json);

    inline for (.{
        .{ wallet, "wallet_get", Args{}, "wallet_reserve", try reserveArgs(&w, item_hex, 1, 1, 1) },
        .{ proposals, "proposal_list", Args{}, "proposal_prepare", try prepareArgs(&w, item_hex, 1) },
        .{ mandates, "mandate_list", view, "mandate_revoke", try revisionArgs(&w, mandate_hex, 1) },
    }) |entry| {
        const service = entry[0];
        const query_op = entry[1];
        const query_args = entry[2];
        const command_op = entry[3];
        const command_args = entry[4];
        for (hostile_principals, 0..) |who, case| {
            errdefer std.debug.print("authority seed=0x{x}, {s}, principal case {d}\n", .{ seed, command_op, case });
            var scratch = std.heap.ArenaAllocator.init(testing.allocator);
            defer scratch.deinit();
            const a = scratch.allocator();
            try testing.expectError(error.Forbidden, authorize(service, a, &control, &main, who, command_op, command_args));
            try testing.expectError(error.Forbidden, w.call(service, command_op, who, command_args, 1));
            try testing.expectError(error.Forbidden, query(service, a, &control, &main, who, query_op, query_args));
            try testing.expect(!consent.isFixture(who));
        }
        for (hostile_ops ++ [_][]const u8{ command_op ++ "\x00", query_op ++ "\xff" }, 0..) |op, case| {
            errdefer std.debug.print("authority seed=0x{x}, {s}, operation case {d}\n", .{ seed, command_op, case });
            var scratch = std.heap.ArenaAllocator.init(testing.allocator);
            defer scratch.deinit();
            const a = scratch.allocator();
            try testing.expect(!service.isCommand(op));
            try testing.expect(!service.isQuery(op));
            try testing.expectError(error.UnsupportedOperation, authorize(service, a, &control, &main, owner, op, command_args));
            try testing.expectError(error.UnsupportedOperation, w.call(service, op, owner, command_args, 1));
            try testing.expectError(error.UnsupportedOperation, query(service, a, &control, &main, owner, op, query_args));
        }
    }

    var after = try w.control.snapshot(1);
    defer after.deinit();
    try testing.expectEqual(control.head, after.head);
    try testing.expectEqual(control.count(), after.count());
}
