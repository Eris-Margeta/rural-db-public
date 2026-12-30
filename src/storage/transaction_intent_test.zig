//! External effect intent, replay and balance behavior through the store API.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const g = t.grants;
const Record = tx.intent.Record;
const testing = std.testing;
const allocator = testing.allocator;
const io = testing.io;

const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 1, .authority = @splat(4), .max_replies = 32 };
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = @splat(5), .authority = config.authority, .read = true, .write = true, .maintain = true };
const account_a: g.ResourceKey = .{ .account_id = @splat(0xa1), .unit_id = @splat(0xcc), .location = .{ .provider = @splat(0xdd) } };
const account_b: g.ResourceKey = .{ .account_id = @splat(0xb1), .unit_id = account_a.unit_id, .location = account_a.location };
const grant_a: tx.Seed = .{ .resource = account_a, .id = @splat(6), .maximum = 100 };
const grant_b: tx.Seed = .{ .resource = account_b, .id = @splat(7), .maximum = 100 };
const effect_id: t.Id = @splat(8);
const second_id: t.Id = @splat(9);
const raw_id: t.Id = @splat(10);

fn reservation(store: *tx.Store, seed: tx.Seed, id: t.Id, maximum: u64) !Record {
    return .{
        .scope = scope,
        .epoch = config.epoch,
        .client = access.client,
        .resource = seed.resource,
        .id = id,
        .parent = seed.id,
        .maximum = maximum,
        .plan = try store.stage(access, "stable provider request bytes"),
        .phase = .reserved,
    };
}

fn observation(before: Record, phase: tx.intent.Phase, evidence: ?t.Hash, actual: u64) Record {
    var result = before;
    result.phase = phase;
    result.evidence = evidence;
    result.actual = actual;
    return result;
}

fn checkBalance(store: *tx.Store, seed: tx.Seed, free: u64, held: u64, spent: u64) !void {
    const row = (try store.balance(access, seed.resource, seed.id)) orelse return error.TestExpectedGrant;
    try testing.expectEqual(free, row.free);
    try testing.expectEqual(held, row.direct);
    try testing.expectEqual(spent, row.spent);
    try testing.expectEqual(seed.maximum, row.free + row.direct + row.spent);
}

fn checkIntent(store: *tx.Store, expected: Record) !void {
    const record = (try store.intentStatus(access, expected.id)) orelse return error.TestExpectedIntent;
    try testing.expectEqual(expected, record);
}

fn checkGeneration(store: *tx.Store, expected: u64) !void {
    try testing.expectEqual(expected, (try store.describe(access, .{ .scope = scope })).generation);
}

fn retire(through: u64, floor: u64) t.Retire {
    return .{ .scope = scope, .client = access.client, .through = through, .expected_floor = floor };
}

fn allocate(seed: tx.Seed, target: t.Id, op: g.Operation, generation: u64, quantity: u64) g.Allocation {
    return .{
        .scope = scope,
        .resource = seed.resource,
        .reservation_id = target,
        .parent_reservation_id = seed.id,
        .previous_generation = generation,
        .operation = op,
        .quantity = quantity,
    };
}

fn rawCommit(serial: u64, reply: t.Hash, ops: []const g.Allocation) t.Commit {
    return .{ .scope = scope, .client = access.client, .serial = serial, .epoch = config.epoch, .allocations = ops, .reply = reply };
}

fn applied(store: *tx.Store, serial: u64, parent_generation: u64, before: ?Record, after: Record, dispatch_once: bool) !void {
    const result = try store.transition(access, serial, parent_generation, before, after);
    defer result.deinit(allocator);
    try testing.expect(!result.result.replayed);
    try testing.expectEqual(dispatch_once, result.may_dispatch);
    try checkIntent(store, after);
}

test "transaction intent lifecycle issue authorizes dispatch once and settlement returns unused funds" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "intent-settle";
    try tx.create(allocator, io, tmp.dir, leaf, config, &.{grant_a});
    var reserved: Record = undefined;
    var issued: Record = undefined;
    var issue_reply: []u8 = undefined;
    {
        var store = try tx.open(allocator, io, tmp.dir, leaf, config);
        defer store.close();
        try testing.expectEqual(null, try store.intentStatus(access, effect_id));
        reserved = try reservation(&store, grant_a, effect_id, 80);
        issued = observation(reserved, .issued, null, 0);
        try applied(&store, 1, 1, null, reserved, false);
        try checkBalance(&store, grant_a, 20, 80, 0);
        try testing.expectError(error.Pending, store.retire(access, retire(1, 0)));

        var changed = issued;
        changed.plan = try store.stage(access, "different provider request bytes");
        try testing.expectError(error.IntentConflict, store.transition(access, 2, 0, reserved, changed));
        try checkGeneration(&store, 1);
        try checkIntent(&store, reserved);
        const receipt = try store.transition(access, 2, 0, reserved, issued);
        errdefer receipt.deinit(allocator);
        try testing.expect(receipt.may_dispatch);
        try testing.expect(!receipt.result.replayed);
        try testing.expectEqual(2, receipt.result.generation);
        try checkIntent(&store, issued);

        const repeat = try store.transition(access, 2, 0, reserved, issued);
        defer repeat.deinit(allocator);
        try testing.expect(repeat.result.replayed);
        try testing.expect(!repeat.may_dispatch);
        try testing.expectEqualSlices(u8, receipt.result.bytes, repeat.result.bytes);
        try checkBalance(&store, grant_a, 20, 80, 0);
        issue_reply = receipt.result.bytes;
    }
    defer allocator.free(issue_reply);

    {
        var store = try tx.open(allocator, io, tmp.dir, leaf, config);
        defer store.close();
        try checkIntent(&store, issued);
        try checkBalance(&store, grant_a, 20, 80, 0);
        const repeat = try store.transition(access, 2, 0, reserved, issued);
        defer repeat.deinit(allocator);
        try testing.expect(repeat.result.replayed);
        try testing.expect(!repeat.may_dispatch);
        try testing.expectEqualSlices(u8, issue_reply, repeat.result.bytes);
        try testing.expectError(error.CompareFailed, store.transition(access, 3, 0, reserved, issued));
        try checkGeneration(&store, 2);

        const evidence = try store.stage(access, "provider receipt charged 27 under the stable effect ID");
        const ops = [_]g.Allocation{allocate(grant_a, effect_id, .spend, 1, 27)};
        try testing.expectError(error.IntentConflict, store.commit(access, rawCommit(3, evidence, &ops)));
        try checkBalance(&store, grant_a, 20, 80, 0);
        const settled = observation(issued, .settled, evidence, 27);
        const decision = try store.transition(access, 3, 0, issued, settled);
        defer decision.deinit(allocator);
        try testing.expect(!decision.may_dispatch);
        try testing.expect(!decision.result.replayed);
        try testing.expectEqual(3, decision.result.generation);
        const duplicate = try store.transition(access, 3, 0, issued, settled);
        defer duplicate.deinit(allocator);
        try testing.expect(duplicate.result.replayed);
        try testing.expect(!duplicate.may_dispatch);
        try testing.expectEqualSlices(u8, decision.result.bytes, duplicate.result.bytes);
        try checkIntent(&store, settled);
        try checkBalance(&store, grant_a, 73, 0, 27);
        const child = (try store.balance(access, grant_a.resource, effect_id)).?;
        try testing.expectEqual(g.Status.returned, child.status);
        try testing.expectEqual(53, child.free);
        try testing.expectEqual(27, child.spent);
        try testing.expectEqual(4, try store.retire(access, retire(3, 0)));
    }

    var reopened = try tx.open(allocator, io, tmp.dir, leaf, config);
    defer reopened.close();
    try checkBalance(&reopened, grant_a, 73, 0, 27);
    try checkGeneration(&reopened, 4);
    try testing.expectEqual(tx.intent.Phase.settled, (try reopened.intentStatus(access, effect_id)).?.phase);
    try testing.expectError(error.Retired, reopened.transition(access, 2, 0, reserved, issued));
    try testing.expect(!try reopened.accountFenced(access, account_a.account_id));
}

test "transaction intent lifecycle refusal and zero charge release their holds" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "intent-refusal-zero";
    try tx.create(allocator, io, tmp.dir, leaf, config, &.{grant_a});
    var store = try tx.open(allocator, io, tmp.dir, leaf, config);
    defer store.close();
    const first = try reservation(&store, grant_a, effect_id, 14);
    try applied(&store, 1, 1, null, first, false);
    const issued = observation(first, .issued, null, 0);
    try applied(&store, 2, 0, first, issued, true);
    try testing.expectError(error.Pending, store.retire(access, retire(2, 0)));
    try checkBalance(&store, grant_a, 86, 14, 0);
    const evidence = try store.stage(access, "provider refused without executing");
    const refused = observation(issued, .refused, evidence, 0);
    try applied(&store, 3, 0, issued, refused, false);
    try checkBalance(&store, grant_a, 100, 0, 0);
    try testing.expectEqual(4, try store.retire(access, retire(3, 0)));

    const second = try reservation(&store, grant_a, second_id, 19);
    const parent = (try store.balance(access, grant_a.resource, grant_a.id)).?;
    try applied(&store, 4, parent.generation, null, second, false);
    const second_issued = observation(second, .issued, null, 0);
    try applied(&store, 5, 0, second, second_issued, true);
    const zero_evidence = try store.stage(access, "completed at a zero charge");
    const zero = observation(second, .settled, zero_evidence, 0);
    try applied(&store, 6, 0, second_issued, zero, false);
    try checkBalance(&store, grant_a, 100, 0, 0);
    try checkIntent(&store, refused);
    const child = (try store.balance(access, grant_a.resource, second_id)).?;
    try testing.expectEqual(g.Status.returned, child.status);
    try testing.expectEqual(19, child.free);
    try testing.expectEqual(0, child.spent);
    try testing.expectEqual(8, try store.retire(access, retire(6, 3)));
}

test "transaction intent lifecycle excess fences one account across reopen and keeps its hold" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "intent-excess";
    try tx.create(allocator, io, tmp.dir, leaf, config, &.{ grant_a, grant_b });
    var excess: Record = undefined;
    {
        var store = try tx.open(allocator, io, tmp.dir, leaf, config);
        defer store.close();
        const reserved = try reservation(&store, grant_a, effect_id, 80);
        try applied(&store, 1, 1, null, reserved, false);
        const issued = observation(reserved, .issued, null, 0);
        try applied(&store, 2, 0, reserved, issued, true);
        const evidence = try store.stage(access, "provider claims a charge of 81 against a hold of 80");
        excess = observation(issued, .excess, evidence, 81);
        try applied(&store, 3, 0, issued, excess, false);
        try testing.expect(try store.accountFenced(access, account_a.account_id));
        try testing.expect(!try store.accountFenced(access, account_b.account_id));
        try checkBalance(&store, grant_a, 20, 80, 0);
        try checkBalance(&store, grant_b, 100, 0, 0);
    }

    var reopened = try tx.open(allocator, io, tmp.dir, leaf, config);
    defer reopened.close();
    try checkGeneration(&reopened, 3);
    try checkIntent(&reopened, excess);
    try checkBalance(&reopened, grant_a, 20, 80, 0);
    try checkBalance(&reopened, grant_b, 100, 0, 0);
    try testing.expect(try reopened.accountFenced(access, account_a.account_id));
    try testing.expect(!try reopened.accountFenced(access, account_b.account_id));
    try testing.expectError(error.Pending, reopened.retire(access, retire(3, 0)));

    const parent = (try reopened.balance(access, grant_a.resource, grant_a.id)).?;
    const blocked = [_]g.Allocation{allocate(grant_a, raw_id, .reserve, parent.generation, 13)};
    try testing.expectError(error.AccountFenced, reopened.commit(access, rawCommit(4, excess.evidence.?, &blocked)));
    try checkGeneration(&reopened, 3);
    try testing.expectEqual(null, try reopened.balance(access, grant_a.resource, raw_id));
    const allowed = [_]g.Allocation{allocate(grant_b, raw_id, .reserve, 1, 13)};
    const other = try reopened.commit(access, rawCommit(4, excess.evidence.?, &allowed));
    defer other.deinit(allocator);
    try testing.expectEqual(4, other.generation);
    try checkBalance(&reopened, grant_a, 20, 80, 0);
    try checkBalance(&reopened, grant_b, 87, 13, 0);
}

test "transaction space protects outstanding effects through failed writes and ambiguous publication" {
    const fault = @import("grove_fault_io.zig");
    const slots = @import("transaction_slots.zig");
    const Host = struct {
        const unit = tx.space.Cost{ .allocation_bytes = 4096, .files = 1, .directories = 1 };
        const floors = tx.space.Floors{ .recovery = unit, .grant = unit, .intent = unit, .part = unit, .pin = unit };
        last: ?tx.space.Proposal = null,
        calls: usize = 0,
        files: u64 = 10_000,

        fn admit(ptr: *anyopaque, p: tx.space.Proposal) bool {
            const self: *@This() = @ptrCast(@alignCast(ptr));
            self.calls += 1;
            self.last = p;
            return (p.required(floors) catch return false).files <= self.files;
        }

        fn shortage(_: *const anyopaque, point: fault.Point, ordinal: u64) fault.Action {
            return if (point == .metadata_write and ordinal == 3) .no_space else .proceed;
        }

        fn lose(_: *anyopaque, step: slots.Step) !void {
            if (step == .directory_sync) return error.Injected;
        }
    };
    var host: Host = .{};
    var cfg = config;
    cfg.space = .{ .context = &host, .admit = Host.admit };
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "space-intent";
    try tx.create(allocator, io, tmp.dir, leaf, cfg, &.{grant_a});
    var held: Record = undefined;
    var issued: Record = undefined;
    var refused: Record = undefined;
    {
        var store = try tx.open(allocator, io, tmp.dir, leaf, cfg);
        defer store.close();
        held = try reservation(&store, grant_a, effect_id, 14);
        host.files = 0;
        try testing.expectError(error.NoSpaceLeft, store.transition(access, 1, 1, null, held));
        const first = host.last.?;
        try testing.expectEqual(1, first.before.grants);
        try testing.expectEqual(0, first.before.intents);
        try testing.expectEqual(3, first.after.grants);
        try testing.expectEqual(2, first.after.intents);
        try testing.expect(first.writes.files >= 8);
        const exact = try first.required(Host.floors);
        host.files = exact.files - 1;
        try testing.expectError(error.NoSpaceLeft, store.transition(access, 1, 1, null, held));
        try testing.expectEqual(first, host.last.?);
        try checkGeneration(&store, 0);
        try checkBalance(&store, grant_a, 100, 0, 0);
        // The authorized write itself can fail after preceding objects reached
        // disk. An orphan cannot grant authority or advance a durable serial.
        host.files = exact.files;
        store.directory.data.fault = .{ .context = &host, .callback = Host.shortage };
        try testing.expectError(error.NoSpaceLeft, store.transition(access, 1, 1, null, held));
        try testing.expectEqual(3, store.directory.data.fault.ordinals[@intFromEnum(fault.Point.metadata_write)]);
        try checkGeneration(&store, 0);
        try testing.expectEqual(null, try store.intentStatus(access, effect_id));
    }
    {
        var store = try tx.open(allocator, io, tmp.dir, leaf, cfg);
        defer store.close();
        try testing.expectEqual(0, host.last.?.after.intents);
        try applied(&store, 1, 1, null, held, false);
        try testing.expectEqual(host.files, (try host.last.?.required(Host.floors)).files);
        // Six files are already reserved for recovery, grants and intents.
        host.files = 6;
        try testing.expectError(error.NoSpaceLeft, store.stage(access, "unrelated work"));
        issued = observation(held, .issued, null, 0);
        try testing.expectError(error.NoSpaceLeft, store.transition(access, 2, 0, held, issued));
        try checkIntent(&store, held);
        try checkBalance(&store, grant_a, 86, 14, 0);
        host.files = 10000;
        store.hook = .{ .context = &host, .visit = Host.lose };
        try testing.expectError(error.OutcomeUnknown, store.transition(access, 2, 0, held, issued));
        try testing.expectError(error.OutcomeUnknown, store.transition(access, 2, 0, held, issued));
    }
    host.files = 4;
    try testing.expectError(error.NoSpaceLeft, tx.open(allocator, io, tmp.dir, leaf, cfg));
    try testing.expectEqual(1, host.last.?.after.intents);
    try testing.expectEqual(3, host.last.?.after.grants);
    host.files = 5;
    {
        var store = try tx.open(allocator, io, tmp.dir, leaf, cfg);
        defer store.close();
        const calls = host.calls;
        const replay = try store.transition(access, 2, 0, held, issued);
        defer replay.deinit(allocator);
        try testing.expect(!replay.may_dispatch and replay.result.replayed);
        try testing.expectEqual(calls, host.calls);
        try checkGeneration(&store, 2);
        host.files = 10000;
        const evidence = try store.stage(access, "verified provider refusal");
        refused = observation(issued, .refused, evidence, 0);
        try applied(&store, 3, 0, issued, refused, false);
        const terminal = host.last.?;
        try testing.expectEqual(1, terminal.after.grants);
        try testing.expectEqual(0, terminal.after.intents);
        try testing.expectEqual(terminal.writes.files + 5, (try terminal.required(Host.floors)).files);
        try checkBalance(&store, grant_a, 100, 0, 0);
        try testing.expectEqual(4, try store.retire(access, retire(3, 0)));
        _ = try store.checkpoint(access, .{ .scope = scope, .generation = 4 });
    }
    host.files = 2;
    var final = try tx.open(allocator, io, tmp.dir, leaf, cfg);
    defer final.close();
    try checkGeneration(&final, 5);
    try checkIntent(&final, refused);
    try checkBalance(&final, grant_a, 100, 0, 0);
    try testing.expectEqual(3, (try final.clientWindow(access)).floor);
}
