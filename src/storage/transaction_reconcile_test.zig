//! Correct excessive external receipts without dropping evidence or held funds.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const State = @import("transaction_state.zig").State;
const r = @import("transaction_records.zig");
const slots = @import("transaction_slots.zig");
const t = tx.types;
const Record = tx.intent.Record;

const testing = std.testing;
const a = testing.allocator;
const io = testing.io;
const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 32 };
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = @splat(5), .authority = config.authority, .read = true, .write = true, .maintain = true };
const resource: t.grants.ResourceKey = .{ .account_id = @splat(6), .unit_id = @splat(7), .location = .{ .provider = @splat(8) } };
const root_id: t.Id = @splat(9);
const leaf = "reconciliation";

fn start(id: u8, maximum: u64, plan: t.Hash) Record {
    return .{
        .scope = scope,
        .epoch = config.epoch,
        .client = access.client,
        .resource = resource,
        .id = @splat(id),
        .parent = root_id,
        .maximum = maximum,
        .plan = plan,
        .phase = .reserved,
    };
}

fn observation(prior: Record, phase: tx.intent.Phase, evidence: ?t.Hash, actual: u64) Record {
    var row = prior;
    row.phase = phase;
    row.evidence = evidence;
    row.actual = actual;
    return row;
}

fn apply(store: *tx.Store, serial: u64, parent_generation: u64, before: ?Record, after: Record) !void {
    const outcome = try store.transition(access, serial, parent_generation, before, after);
    defer outcome.deinit(a);
    try testing.expectEqual(after.phase == .issued, outcome.may_dispatch);
    try testing.expect(!outcome.result.replayed);
    try testing.expectEqual(after, (try store.intentStatus(access, after.id)).?);
}

fn expectBalance(store: *tx.Store, free: u64, held: u64, spent: u64) !void {
    const row = (try store.balance(access, resource, root_id)) orelse return error.MissingTestGrant;
    try testing.expectEqual(free, row.free);
    try testing.expectEqual(held, row.direct);
    try testing.expectEqual(spent, row.spent);
    try testing.expectEqual(100, row.free + row.direct + row.spent);
}

fn expectAudit(store: *tx.Store, excessive: Record, corrected: Record) !void {
    const name = tx.intent.effect(excessive.id);
    const original = try store.factPayload(access, &name, 3, 512);
    defer a.free(original);
    const correction = try store.factPayload(access, &name, 4, 512);
    defer a.free(correction);
    try testing.expectEqual(excessive, try Record.decode(original));
    try testing.expectEqual(corrected, try Record.decode(correction));
    const earlier = (try store.fact(access, &name, 3)) orelse return error.MissingTestEvidence;
    const later = (try store.fact(access, &name, 4)) orelse return error.MissingTestEvidence;
    try testing.expectEqual(@as(?t.Hash, earlier.hash), later.previous);
}

const LostCorrection = struct {
    fn inject(_: *anyopaque, step: slots.Step) !void {
        if (step == .directory_sync) return error.LostCorrectionReply;
    }
};

test "transaction reconcile preserves independent fences and admits confirmed outcomes on fenced accounts" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{.{ .resource = resource, .id = root_id, .maximum = 100 }});
    var excess_a: Record = undefined;
    var excess_b: Record = undefined;
    var correction_a: Record = undefined;
    var correction_b: Record = undefined;
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        const plan = try store.stage(access, "stable provider plan");
        const held_a = start(10, 40, plan);
        const held_b = start(11, 30, plan);
        const held_c = start(12, 20, plan);
        const held_d = start(13, 10, plan);
        try apply(&store, 1, 1, null, held_a);
        try apply(&store, 2, 2, null, held_b);
        try apply(&store, 3, 3, null, held_c);
        try apply(&store, 4, 4, null, held_d);
        const issued_a = observation(held_a, .issued, null, 0);
        const issued_b = observation(held_b, .issued, null, 0);
        const issued_c = observation(held_c, .issued, null, 0);
        try apply(&store, 5, 0, held_a, issued_a);
        try apply(&store, 6, 0, held_b, issued_b);
        try apply(&store, 7, 0, held_c, issued_c);

        excess_a = observation(issued_a, .excess, try store.stage(access, "provider receipt A claimed 41"), 41);
        excess_b = observation(issued_b, .excess, try store.stage(access, "provider receipt B claimed 31"), 31);
        try apply(&store, 8, 0, issued_a, excess_a);
        try testing.expect(try store.accountFenced(access, resource.account_id));
        try apply(&store, 9, 0, issued_b, excess_b);
        try expectBalance(&store, 0, 100, 0);
        try testing.expectError(error.AccountFenced, store.transition(access, 10, 5, null, start(14, 1, plan)));
        try testing.expectError(error.AccountFenced, store.transition(access, 10, 0, held_d, observation(held_d, .issued, null, 0)));

        const settled_c = observation(issued_c, .settled, try store.stage(access, "provider confirmed C charged 9"), 9);
        try apply(&store, 10, 0, issued_c, settled_c);
        const cancelled_d = observation(held_d, .refused, try store.stage(access, "supervisor verified D was never issued"), 0);
        try apply(&store, 11, 0, held_d, cancelled_d);
        try expectBalance(&store, 21, 70, 9);
        try testing.expect(try store.accountFenced(access, resource.account_id));

        correction_a = observation(excess_a, .settled, try store.stage(access, "provider corrected A to 13"), 13);
        correction_b = observation(excess_b, .refused, try store.stage(access, "provider verified cancellation of B"), 0);
    }
    {
        var reopened = try tx.open(a, io, tmp.dir, leaf, config);
        defer reopened.close();
        try testing.expect(try reopened.accountFenced(access, resource.account_id));
        try testing.expectError(error.IntentConflict, reopened.transition(access, 12, 0, excess_a, observation(excess_a, .settled, excess_a.evidence, 13)));
        try testing.expectError(error.InvalidRecord, reopened.transition(access, 12, 0, excess_a, observation(excess_a, .settled, correction_a.evidence, 41)));

        var forged_prior = excess_a;
        forged_prior.evidence = excess_b.evidence;
        try testing.expectError(error.CompareFailed, reopened.transition(access, 12, 0, forged_prior, correction_a));

        var plan: tx.intent.Plan = .{};
        const direct = try plan.build(12, 0, excess_a, correction_a);
        try testing.expect(tx.intent.requiresMaintenance(direct));
        try testing.expectError(error.AccessDenied, reopened.commit(.{
            .scope = scope,
            .epoch = config.epoch,
            .client = access.client,
            .authority = config.authority,
            .read = true,
            .write = true,
            .maintain = false,
        }, direct));
        var another = access;
        another.client[0] ^= 1;
        try testing.expectError(error.AccessDenied, reopened.transition(another, 1, 0, excess_a, correction_a));
        try expectBalance(&reopened, 21, 70, 9);

        var fault: u8 = 0;
        reopened.hook = .{ .context = &fault, .visit = LostCorrection.inject };
        try testing.expectError(error.OutcomeUnknown, reopened.transition(access, 12, 0, excess_a, correction_a));
    }
    {
        var reopened = try tx.open(a, io, tmp.dir, leaf, config);
        defer reopened.close();
        try expectBalance(&reopened, 48, 30, 22);
        try testing.expect(try reopened.accountFenced(access, resource.account_id));
        try expectAudit(&reopened, excess_a, correction_a);
        const replay = try reopened.transition(access, 12, 0, excess_a, correction_a);
        defer replay.deinit(a);
        try testing.expect(replay.result.replayed);
        try testing.expect(!replay.may_dispatch);
        try testing.expectEqual(12, replay.result.generation);
        try expectBalance(&reopened, 48, 30, 22);

        try testing.expectError(error.Pending, reopened.retire(access, .{ .scope = scope, .client = access.client, .through = 12, .expected_floor = 0 }));
        try apply(&reopened, 13, 0, excess_b, correction_b);
        try expectBalance(&reopened, 78, 0, 22);
        try testing.expect(!try reopened.accountFenced(access, resource.account_id));
        try expectAudit(&reopened, excess_b, correction_b);
    }
    var final = try tx.open(a, io, tmp.dir, leaf, config);
    defer final.close();
    try testing.expect(!try final.accountFenced(access, resource.account_id));
    try expectAudit(&final, excess_a, correction_a);
    try expectAudit(&final, excess_b, correction_b);
    try testing.expectEqual(14, try final.retire(access, .{ .scope = scope, .client = access.client, .through = 13, .expected_floor = 0 }));
    const root = (try final.balance(access, resource, root_id)).?;
    try apply(&final, 14, root.generation, null, start(14, 1, excess_a.plan));
    try expectBalance(&final, 77, 1, 22);
}

test "transaction reconcile recognizes legacy excess bytes during replay only" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{.{ .resource = resource, .id = root_id, .maximum = 100 }});
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    const held = start(10, 50, try store.stage(access, "legacy issue plan"));
    try apply(&store, 1, 1, null, held);
    const issued = observation(held, .issued, null, 0);
    try apply(&store, 2, 0, held, issued);
    const excess = observation(issued, .excess, try store.stage(access, "legacy excess 51"), 51);
    _ = try store.stage(access, &try excess.encode());

    var plan: tx.intent.Plan = .{};
    var request = try plan.build(3, 0, issued, excess);
    const old_key = tx.intent.account(resource.account_id);
    var old_expected = plan.expected;
    old_expected[1].key = &old_key;
    var old_writes = plan.writes;
    old_writes[1].key = &old_key;
    request.expected = &old_expected;
    request.writes = &old_writes;
    const bytes = try tx.wire.encode(a, .{ .commit = request });
    defer a.free(bytes);
    var compatibility: tx.intent.Plan = .{};
    const legacy = try compatibility.buildLegacyExcess(3, issued, excess);
    const reconstructed = try tx.wire.encode(a, .{ .commit = legacy });
    defer a.free(reconstructed);
    try testing.expectEqualSlices(u8, bytes, reconstructed);
    try testing.expectError(error.IntentConflict, compatibility.buildLegacyExcess(3, issued, held));
    try testing.expectError(error.IntentConflict, store.commit(access, request));

    var view: State = .{
        .a = a,
        .data = &store.directory.data,
        .head = store.head,
        .hash = store.directory.slot.descriptor,
        .rows = store.rows,
        .max_replies = config.max_replies,
        .intent_debt = store.intent_debt,
    };
    try testing.expectError(error.IntentConflict, tx.intent.validate(view, request, bytes));
    view.verify_only = true;
    try testing.expectEqual(0, try tx.intent.validate(view, request, bytes));
    try expectBalance(&store, 50, 50, 0);

    // Reconstruct the named roots of an existing legacy fence without
    // publishing a legacy write through the live transaction interface.
    view.verify_only = false;
    var keys = view.tree(.keys);
    try keys.put(a, &old_key, &(r.Key{ .generation = 1, .address = request.reply }).encode());
    try keys.put(a, &tx.intent.effect(excess.id), &(r.Key{ .generation = 3, .address = request.reply }).encode());
    view.head.roots[@intFromEnum(r.Table.keys)] = keys.root;
    try testing.expect(try tx.intent.fenced(view, resource.account_id));
    const correction = observation(excess, .refused, try store.stage(access, "legacy receipt cancelled"), 0);
    const corrected = try store.stage(access, &try correction.encode());
    try keys.put(a, &tx.intent.effect(excess.id), &(r.Key{ .generation = 4, .address = corrected }).encode());
    view.head.roots[@intFromEnum(r.Table.keys)] = keys.root;
    try testing.expect(!try tx.intent.fenced(view, resource.account_id));
}
