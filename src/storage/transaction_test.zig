//! Cross-table invariants and recovery through the public embedded interface.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const g = t.grants;
const e = std.testing;
const a = e.allocator;
const io = e.io;
const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 5, .authority = @splat(4), .max_replies = 32 };
const access: tx.Access = .{ .scope = scope, .client = @splat(5), .authority = config.authority, .epoch = config.epoch, .read = true, .write = true, .maintain = true };
const resource: g.ResourceKey = .{ .account_id = @splat(6), .unit_id = @splat(7), .location = .{ .provider = @splat(8) } };
const seed: tx.Seed = .{ .resource = resource, .id = @splat(9), .maximum = 100 };
const reservation: t.Id = @splat(10);
const key = "factory/work/1";

fn action(op: g.Operation, generation: u64, quantity: u64) g.Allocation {
    return .{ .scope = scope, .resource = resource, .parent_reservation_id = seed.id, .reservation_id = reservation, .operation = op, .previous_generation = generation, .quantity = quantity };
}
fn request(serial: u64, blob: t.Hash) t.Commit {
    return .{ .scope = scope, .client = access.client, .serial = serial, .epoch = config.epoch, .reply = blob };
}
fn query(q: t.Commit) !t.Resolve {
    const raw = try tx.wire.encode(a, .{ .commit = q });
    defer a.free(raw);
    return .{ .scope = q.scope, .client = q.client, .serial = q.serial, .digest = tx.wire.digest(raw) };
}
fn checkKey(store: *tx.Store, n: u64, generation: u64, address: ?t.Hash) !void {
    const page = try store.readAt(access, .{ .scope = scope, .generation = n, .keys = &.{key}, .credit = 512 });
    defer page.deinit(a);
    try e.expectEqual(1, page.entries.len);
    try e.expectEqual(generation, page.entries[0].value.generation);
    try e.expectEqualDeep(address, page.entries[0].value.address);
}
fn checkBudget(store: *tx.Store, free: u64, held: u64, spent: u64) !void {
    const row = (try store.balance(access, resource, seed.id)).?;
    try e.expectEqual(free, row.free);
    try e.expectEqual(held, row.direct);
    try e.expectEqual(spent, row.spent);
}
fn checkPosition(store: *tx.Store, n: u64, live: u64) !void {
    const d = try store.describe(access, .{ .scope = scope, .required = &.{ "atomic-commit", "grants" } });
    try e.expectEqual(n, d.generation);
    try e.expectEqual(live, d.live_replies);
}

test "transaction joint decision resolves after reply loss, settles once, checkpoints and retires" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "home", config, &.{seed});
    var store = try tx.open(a, io, tmp.dir, "home", config);
    var live = true;
    defer if (live) store.close();
    try e.expectError(error.WouldBlock, tx.open(a, io, tmp.dir, "home", config));
    const blob = try store.stage(access, "intent-a");
    var q = request(1, blob);
    q.expected = &.{.{ .key = key, .generation = 0 }};
    q.writes = &.{.{ .key = key, .address = blob }};
    q.facts = &.{
        .{ .stream = "billing", .sequence = 1, .kind = 1, .schema = 1, .payload = blob },
        .{ .stream = "jobs", .sequence = 1, .kind = 1, .schema = 1, .payload = blob },
        .{ .stream = "jobs", .sequence = 2, .kind = 2, .schema = 1, .payload = blob },
    };
    q.pins = &.{.{ .id = @splat(11), .owner = access.client, .op = .acquire, .root = blob, .kind = .blob }};
    q.allocations = &.{action(.reserve, 1, 80)};
    const lookup = try query(q);
    try e.expectEqual(null, try store.resolve(access, lookup));
    const first = try store.commit(access, q);
    defer first.deinit(a);
    try e.expect(!first.replayed);
    try checkPosition(&store, 1, 1);
    try checkBudget(&store, 20, 80, 0);
    try e.expectEqual(2, (try store.frontier(access, "jobs")).sequence);
    const admission = (try store.fact(access, "jobs", 1)).?;
    const following = (try store.fact(access, "jobs", 2)).?;
    try e.expectEqualDeep(admission.hash, following.previous.?);
    try e.expectEqualDeep(following.hash, (try store.frontier(access, "jobs")).hash.?);
    try e.expectEqual(null, try store.fact(access, "jobs", 3));
    try e.expectError(error.Malformed, store.fact(access, "jobs", 0));
    try e.expectError(error.CreditTooSmall, store.factPayload(access, "jobs", 2, 1));
    const body = try store.factPayload(access, "jobs", 2, 32);
    defer a.free(body);
    try e.expectEqualStrings("intent-a", body);
    try e.expectEqual(1, (try store.frontier(access, "billing")).sequence);
    try e.expectEqualDeep(q.pins[0], (try store.pin(access, @splat(11))).?);
    const retire: t.Retire = .{ .scope = scope, .client = access.client, .through = 1, .expected_floor = 0 };
    try e.expectError(error.Pending, store.retire(access, retire));
    store.close();
    live = false;
    store = try tx.open(a, io, tmp.dir, "home", config);
    live = true;
    const saved = (try store.resolve(access, lookup)).?;
    defer saved.deinit(a);
    try e.expectEqualSlices(u8, first.bytes, saved.bytes);
    try checkBudget(&store, 20, 80, 0);
    var conflict = q;
    conflict.allocations = &.{action(.reserve, 1, 81)};
    try e.expectError(error.OperationConflict, store.commit(access, conflict));
    try e.expectError(error.OperationConflict, store.resolve(access, try query(conflict)));
    const receipt = try store.stage(access, "terminal-27");
    var settle = request(2, receipt);
    settle.expected = &.{.{ .key = key, .generation = 1, .address = blob }};
    settle.writes = &.{.{ .key = key }};
    settle.facts = &.{.{ .stream = "billing", .sequence = 2, .kind = 3, .schema = 1, .payload = receipt }};
    settle.allocations = &.{ action(.spend, 1, 27), action(.return_unused, 2, 53) };
    const second = try store.commit(access, settle);
    defer second.deinit(a);
    const replay = try store.commit(access, q);
    defer replay.deinit(a);
    try e.expect(replay.replayed);
    try e.expectEqual(1, replay.generation);
    try e.expectEqualSlices(u8, first.bytes, replay.bytes);
    try checkBudget(&store, 73, 0, 27);
    try checkKey(&store, 0, 0, null);
    try checkKey(&store, 1, 1, blob);
    try checkKey(&store, 2, 2, null);
    var stale = q;
    stale.serial = 3;
    try e.expectError(error.CompareFailed, store.commit(access, stale));
    try e.expectError(error.GenerationUnavailable, store.readAt(access, .{ .scope = scope, .generation = 3, .keys = &.{key}, .credit = 512 }));
    try e.expectError(error.FloorConflict, store.retire(access, .{ .scope = scope, .client = access.client, .through = 3, .expected_floor = 0 }));
    try e.expectEqual(3, try store.retire(access, retire));
    try e.expectError(error.FloorConflict, store.retire(access, retire));
    try e.expectError(error.Retired, store.resolve(access, lookup));
    try e.expectError(error.Retired, store.commit(access, q));
    try e.expectError(error.StaleGeneration, store.checkpoint(access, .{ .scope = scope, .generation = 2 }));
    try e.expectError(error.FloorConflict, store.checkpoint(access, .{ .scope = scope, .generation = 3, .floors = &.{.{ .client = access.client, .through = 2 }} }));
    const cp = try store.checkpoint(access, .{ .scope = scope, .generation = 3, .floors = &.{.{ .client = access.client, .through = 1 }} });
    try e.expectEqual(4, cp.generation);
    try e.expect(cp.clients != null and cp.streams != null);
    store.close();
    live = false;
    var cfg = config;
    cfg.minimum_generation = 4;
    store = try tx.open(a, io, tmp.dir, "home", cfg);
    live = true;
    try checkPosition(&store, 4, 1);
    try checkKey(&store, 1, 1, blob);
    try checkKey(&store, 4, 2, null);
    try checkBudget(&store, 73, 0, 27);
    try e.expectError(error.Retired, store.commit(access, q));
    const settled_again = try store.commit(access, settle);
    defer settled_again.deinit(a);
    try e.expectEqualSlices(u8, second.bytes, settled_again.bytes);
    try e.expectEqual(2, (try store.frontier(access, "billing")).sequence);
}

test "transaction joint refusal leaves no visible child and reserves completion replies" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var cfg = config;
    cfg.max_replies = 4;
    try tx.create(a, io, tmp.dir, "bounded", cfg, &.{seed});
    var store = try tx.open(a, io, tmp.dir, "bounded", cfg);
    var opened = true;
    defer if (opened) store.close();
    const blob = try store.stage(access, "capacity");
    var q = request(1, blob);
    q.expected = &.{.{ .key = key, .generation = 0 }};
    q.writes = &.{.{ .key = key, .address = blob }};
    q.facts = &.{.{ .stream = "jobs", .sequence = 1, .kind = 1, .schema = 1, .payload = blob }};
    q.allocations = &.{action(.reserve, 1, 101)};
    try e.expectError(error.InsufficientBalance, store.commit(access, q));
    try checkKey(&store, 0, 0, null);
    try checkPosition(&store, 0, 0);
    try checkBudget(&store, 100, 0, 0);
    try e.expectEqual(0, (try store.frontier(access, "jobs")).sequence);
    try e.expectEqual(null, try store.resolve(access, try query(q)));
    q.allocations = &.{action(.reserve, 1, 80)};
    const first = try store.commit(access, q);
    defer first.deinit(a);
    var q2 = request(2, blob);
    try e.expectError(error.ReplayFull, store.commit(access, q2));
    const checkpoint = try store.checkpoint(access, .{ .scope = scope, .generation = 1 });
    try e.expectEqual(2, checkpoint.generation);
    store.close();
    opened = false;
    store = try tx.open(a, io, tmp.dir, "bounded", cfg);
    opened = true;
    const replay = try store.commit(access, q);
    defer replay.deinit(a);
    try e.expect(replay.replayed);
    try e.expectEqualSlices(u8, first.bytes, replay.bytes);
    try e.expectError(error.ReplayFull, store.commit(access, q2));
    q2.facts = &.{.{ .stream = "jobs", .sequence = 3, .kind = 1, .schema = 1, .payload = blob }};
    try e.expectError(error.SequenceGap, store.commit(access, q2));
    q2.facts = &.{};
    q2.allocations = &.{action(.spend, 1, 27)};
    const spent = try store.commit(access, q2);
    defer spent.deinit(a);
    try checkBudget(&store, 20, 53, 27);
    var q3 = request(3, blob);
    q3.allocations = &.{action(.return_unused, 2, 53)};
    const returned = try store.commit(access, q3);
    defer returned.deinit(a);
    try checkBudget(&store, 73, 0, 27);
    try checkPosition(&store, 4, 3);
    const ordinary = request(4, blob);
    try e.expectError(error.ReplayFull, store.commit(access, ordinary));
    try e.expectEqual(5, try store.retire(access, .{ .scope = scope, .client = access.client, .through = 3, .expected_floor = 0 }));
    try checkPosition(&store, 5, 0);
    store.close();
    opened = false;
    store = try tx.open(a, io, tmp.dir, "bounded", cfg);
    opened = true;
    try e.expectError(error.Retired, store.commit(access, q));
    const admitted = try store.commit(access, ordinary);
    defer admitted.deinit(a);
    try e.expect(!admitted.replayed);
    try checkPosition(&store, 6, 1);
    try checkBudget(&store, 73, 0, 27);
}

fn allow(ctx: *anyopaque, _: t.Id, _: t.Request) bool {
    const enabled: *bool = @ptrCast(ctx);
    return enabled.*;
}

test "transaction joint scope authority policy and enrollment precede replay" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "auth", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "auth", config);
    defer store.close();
    const blob = try store.stage(access, "secret");
    var allowed = true;
    var caller = access;
    caller.policy = .{ .context = &allowed, .allow = allow };
    const q = request(1, blob);
    try e.expectError(error.FeatureUnsupported, store.describe(caller, .{ .scope = scope, .required = &.{"unavailable"} }));
    try e.expectError(error.VersionUnsupported, store.describe(caller, .{ .scope = scope, .reader_floor = 2 }));
    try e.expectError(error.SerialGap, store.commit(caller, request(2, blob)));
    var stale = q;
    stale.epoch -= 1;
    try e.expectError(error.StaleEpoch, store.commit(caller, stale));
    const first = try store.commit(caller, q);
    defer first.deinit(a);
    const lookup = try query(q);
    allowed = false;
    try e.expectError(error.AccessDenied, store.commit(caller, q));
    try e.expectError(error.AccessDenied, store.resolve(caller, lookup));
    var other = access;
    other.client[0] ^= 1;
    try e.expectError(error.AccessDenied, store.resolve(other, lookup));
    other = access;
    other.scope.tenant_id[0] ^= 1;
    try e.expectError(error.AccessDenied, store.commit(other, q));
    other = access;
    other.authority[0] ^= 1;
    try e.expectError(error.AccessDenied, store.resolve(other, lookup));
    other = access;
    other.write = false;
    try e.expectError(error.AccessDenied, store.commit(other, q));
    try checkPosition(&store, 1, 1);
}

fn reservationRecord(plan: t.Hash) tx.intent.Record {
    return .{ .scope = scope, .epoch = config.epoch, .client = access.client, .resource = resource, .parent = seed.id, .id = reservation, .maximum = 80, .plan = plan, .phase = .reserved };
}

test "transaction joint external intent capacity is held through issue and loss" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    for ([_]u64{ 5, 6 }) |limit| {
        var cfg = config;
        cfg.max_replies = limit;
        const leaf = if (limit == 5) "small" else "exact";
        try tx.create(a, io, tmp.dir, leaf, cfg, &.{seed});
        var store = try tx.open(a, io, tmp.dir, leaf, cfg);
        var live = true;
        defer if (live) store.close();
        const plan = try store.stage(access, "immutable parameters");
        const held = reservationRecord(plan);
        if (limit == 5) {
            try e.expectError(error.ReplayFull, store.transition(access, 1, 1, null, held));
            try checkBudget(&store, 100, 0, 0);
            try checkPosition(&store, 0, 0);
            continue;
        }
        const reserve = try store.transition(access, 1, 1, null, held);
        defer reserve.deinit(a);
        try e.expect(!reserve.may_dispatch);
        try e.expectError(error.ReplayFull, store.commit(access, request(2, plan)));
        store.close();
        live = false;
        store = try tx.open(a, io, tmp.dir, leaf, cfg);
        live = true;
        try e.expectError(error.ReplayFull, store.commit(access, request(2, plan)));
        var issued = held;
        issued.phase = .issued;
        const issue = try store.transition(access, 2, 0, held, issued);
        defer issue.deinit(a);
        try e.expect(issue.may_dispatch);
        store.close();
        live = false;
        store = try tx.open(a, io, tmp.dir, leaf, cfg);
        live = true;
        const duplicate = try store.transition(access, 2, 0, held, issued);
        defer duplicate.deinit(a);
        try e.expect(!duplicate.may_dispatch and duplicate.result.replayed);
        try e.expectEqualSlices(u8, issue.result.bytes, duplicate.result.bytes);
        try e.expectError(error.ReplayFull, store.commit(access, request(3, plan)));
        var overrun = issued;
        overrun.phase = .excess;
        overrun.actual = 81;
        overrun.evidence = try store.stage(access, "signed charge above maximum");
        const fenced = try store.transition(access, 3, 0, issued, overrun);
        defer fenced.deinit(a);
        try e.expect(!fenced.may_dispatch);
        try e.expect(try store.accountFenced(access, resource.account_id));
        try checkBudget(&store, 20, 80, 0);
        try checkPosition(&store, 3, 3);
        try e.expectError(error.Pending, store.retire(access, .{ .scope = scope, .client = access.client, .through = 3, .expected_floor = 0 }));
    }
}

test "transaction joint intent dispatch requires the full evidence and exact key transition" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "domain", config, &.{seed});
    var store = try tx.open(a, io, tmp.dir, "domain", config);
    defer store.close();
    const plan_hash = try store.stage(access, "plan");
    const held = reservationRecord(plan_hash);
    const reserve = try store.transition(access, 1, 1, null, held);
    defer reserve.deinit(a);
    var issued = held;
    issued.phase = .issued;
    var plan: tx.intent.Plan = .{};
    var q = try plan.build(2, 0, held, issued);
    _ = try store.stage(access, &try issued.encode());
    q.facts = &.{};
    try e.expectError(error.IntentConflict, store.commit(access, q));
    q = try plan.build(2, 0, held, issued);
    q.writes = &.{};
    try e.expectError(error.IntentConflict, store.commit(access, q));
    q = try plan.build(2, 0, held, issued);
    q.allocations = &.{action(.return_unused, 1, 80)};
    try e.expectError(error.IntentConflict, store.commit(access, q));
    try checkPosition(&store, 1, 1);
    try checkBudget(&store, 20, 80, 0);
    const issue = try store.transition(access, 2, 0, held, issued);
    defer issue.deinit(a);
    var receipt = issued;
    receipt.phase = .settled;
    receipt.actual = 27;
    receipt.evidence = @import("arena.zig").blake3Multihash("missing receipt");
    try e.expectError(error.NotFound, store.transition(access, 3, 0, issued, receipt));
    try checkBudget(&store, 20, 80, 0);
    try checkPosition(&store, 2, 2);
}

test "transaction joint restricted host meters staging and revokes inspection independently" {
    const arena = @import("arena.zig");
    const Gate = struct {
        fn stage(ctx: *anyopaque, who: t.Id, count: usize) bool {
            const enabled: *bool = @ptrCast(ctx);
            return enabled.* and std.meta.eql(who, access.client) and count <= 4;
        }
        fn inspect(ctx: *anyopaque, who: t.Id) bool {
            const enabled: *bool = @ptrCast(ctx);
            return enabled.* and std.meta.eql(who, access.client);
        }
    };
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "gate", config, &.{seed});
    var store = try tx.open(a, io, tmp.dir, "gate", config);
    defer store.close();
    var allowed = true;
    var caller = access;
    caller.policy = .{ .context = &allowed, .allow = allow };
    try e.expectError(error.AccessDenied, store.stage(caller, "byte"));
    try e.expectError(error.AccessDenied, store.balance(caller, resource, seed.id));
    try e.expectError(error.Corrupt, store.directory.data.looseBlobSize(arena.blake3Multihash("byte")));
    caller.policy.?.allow_stage = Gate.stage;
    caller.policy.?.allow_inspect = Gate.inspect;
    try e.expectError(error.AccessDenied, store.stage(caller, "bytes"));
    try e.expectEqual(4, try store.directory.data.looseBlobSize(try store.stage(caller, "byte")));
    try e.expect((try store.balance(caller, resource, seed.id)) != null);
    allowed = false;
    try e.expectError(error.AccessDenied, store.stage(caller, "byte"));
    try e.expectError(error.AccessDenied, store.frontier(caller, "events"));
    try checkPosition(&store, 0, 0);
}

test "transaction joint live loss of a committed request, receipt or historical root fences the writer" {
    for (0..4) |damage| {
        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        try tx.create(a, io, tmp.dir, "damaged", config, &.{});
        {
            var store = try tx.open(a, io, tmp.dir, "damaged", config);
            defer store.close();
            const q = request(1, try store.stage(access, "reply"));
            const result = try store.commit(access, q);
            defer result.deinit(a);
            const hash = switch (damage) {
                0 => store.head.request.?,
                1, 3 => store.head.outcome.?,
                else => store.head.previous.?,
            };
            const name = @import("arena.zig").hexName(hash);
            try store.directory.data.dir.deleteFile(io, name[4..6].* ++ "/" ++ name);
            switch (damage) {
                0, 1 => try e.expectError(error.Corrupt, store.resolve(access, try query(q))),
                2 => try e.expectError(error.Corrupt, store.readAt(access, .{ .scope = scope, .generation = 0, .keys = &.{key}, .credit = 512 })),
                else => try e.expectError(error.Corrupt, store.retire(access, .{ .scope = scope, .client = access.client, .through = 1, .expected_floor = 0 })),
            }
            try e.expectError(error.OutcomeUnknown, store.commit(access, q));
            try e.expectError(error.OutcomeUnknown, store.resolve(access, try query(q)));
        }
        try e.expectError(error.Corrupt, tx.open(a, io, tmp.dir, "damaged", config));
    }
}

test "transaction joint replay honors current permission without spending scarce staging credit again" {
    const Meter = struct {
        granted: bool = true,
        calls: usize = 0,
        fn check(ctx: *anyopaque, _: t.Id, _: t.Request) bool {
            const m: *@This() = @ptrCast(@alignCast(ctx));
            return m.granted;
        }
        fn debit(ctx: *anyopaque, _: t.Id, _: usize) bool {
            const m: *@This() = @ptrCast(@alignCast(ctx));
            m.calls += 1;
            return m.calls <= 2;
        }
    };
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "meter", config, &.{seed});
    var meter: Meter = .{};
    var caller = access;
    caller.policy = .{ .context = &meter, .allow = Meter.check, .allow_stage = Meter.debit };
    var held: tx.intent.Record = undefined;
    var issued: tx.intent.Record = undefined;
    var saved: []u8 = undefined;
    {
        var store = try tx.open(a, io, tmp.dir, "meter", config);
        defer store.close();
        held = reservationRecord(try store.stage(access, "immutable plan"));
        issued = held;
        issued.phase = .issued;
        const reserve = try store.transition(caller, 1, 1, null, held);
        defer reserve.deinit(a);
        try e.expectError(error.SerialGap, store.transition(caller, 3, 0, held, issued));
        try e.expectError(error.OperationConflict, store.transition(caller, 1, 0, held, issued));
        try e.expectError(error.AddressMismatch, store.commitWithReply(caller, request(2, held.plan), "different"));
        try e.expectEqual(1, meter.calls);
        const issue = try store.transition(caller, 2, 0, held, issued);
        defer issue.deinit(a);
        try e.expect(issue.may_dispatch);
        saved = try a.dupe(u8, issue.result.bytes);
    }
    defer a.free(saved);
    var store = try tx.open(a, io, tmp.dir, "meter", config);
    defer store.close();
    meter.granted = false;
    try e.expectError(error.AccessDenied, store.transition(caller, 2, 0, held, issued));
    meter.granted = true;
    const replay = try store.transition(caller, 2, 0, held, issued);
    defer replay.deinit(a);
    try e.expect(replay.result.replayed and !replay.may_dispatch);
    try e.expectEqualSlices(u8, saved, replay.result.bytes);
    try e.expectEqual(2, meter.calls);
    try checkBudget(&store, 20, 80, 0);
    try checkPosition(&store, 2, 2);
}
test "transaction joint checkpoint image replays only the verified suffix and cannot undo retirement" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const policy: t.Digest = @splat(75);
    try tx.create(a, io, tmp.dir, "home", config, &.{seed});
    var bytes: [tx.checkpoint_image.size]u8 = undefined;
    var admission: t.Commit = undefined;
    var terminal: t.Commit = undefined;
    var before: t.Hash = undefined;
    const fact_stream = "jobs";
    const grant = [_]g.Allocation{action(.reserve, 1, 80)};
    const changes = [_]g.Allocation{ action(.spend, 1, 27), action(.return_unused, 2, 53) };
    var facts: [1]t.Fact = undefined;
    var pins: [1]t.Pin = undefined;
    {
        var store = try tx.open(a, io, tmp.dir, "home", config);
        defer store.close();
        before = try store.stage(access, "immutable");
        admission = request(1, before);
        admission.allocations = &grant;
        facts[0] = .{ .stream = fact_stream, .sequence = 1, .kind = 1, .schema = 1, .payload = before };
        pins[0] = .{ .id = @splat(11), .owner = access.client, .op = .acquire, .root = before, .kind = .blob };
        admission.facts = &facts;
        admission.pins = &pins;
        (try store.commit(access, admission)).deinit(a);
        const cp = try store.checkpoint(access, .{ .scope = scope, .generation = 1 });
        var denied = access;
        denied.maintain = false;
        try e.expectError(error.AccessDenied, store.checkpointImage(denied, cp, policy));
        bytes = try store.checkpointImage(access, cp, policy);
        const image = try tx.checkpoint_image.Image.decode(&bytes);
        try e.expectEqualDeep(cp.root, image.address());
        try e.expect(image.finish_debt != 0);
        terminal = request(2, try store.stage(access, "terminal"));
        terminal.allocations = &changes;
        (try store.commit(access, terminal)).deinit(a);
        try e.expectError(error.StaleGeneration, store.checkpointImage(access, cp, policy));
        try e.expectEqual(4, try store.retire(access, .{ .scope = scope, .client = access.client, .through = 1, .expected_floor = 0 }));
    }
    const audit: tx.Audit = .{ .bytes = &bytes, .policy = policy, .max_tail = 2 };
    var report: tx.Report = .{};
    {
        var reopened = try tx.openAudited(a, io, tmp.dir, "home", config, audit, &report);
        defer reopened.close();
        try e.expectEqual(.matched, report.verdict);
        try e.expectEqual(2, report.base.?);
        try e.expectEqual(2, report.tail_replayed);
        try e.expectEqual(4, report.selected);
        try checkBudget(&reopened, 73, 0, 27);
        try e.expectEqualDeep(pins[0], (try reopened.pin(access, pins[0].id)).?);
        try e.expectEqualDeep(before, (try reopened.fact(access, fact_stream, 1)).?.payload);
        try e.expectError(error.Retired, reopened.commit(access, admission));
        const repeat = try reopened.commit(access, terminal);
        defer repeat.deinit(a);
        try e.expect(repeat.replayed);
    }
    const original = try tx.checkpoint_image.Image.decode(&bytes);
    for (0..7) |damage| {
        var hint = audit;
        var proposed = original;
        switch (damage) {
            0 => hint.policy[0] ^= 1,
            1 => hint.max_tail = 1,
            2 => proposed.head.roots[@intFromEnum(@import("transaction_records.zig").Table.pins)] = null,
            3 => proposed.head.roots[@intFromEnum(@import("transaction_records.zig").Table.clients)] = null,
            4 => proposed.finish_debt = 0,
            5 => proposed.authority[0] ^= 1,
            else => {},
        }
        var modified = try proposed.encode();
        if (damage == 6) modified[modified.len - 1] ^= 1;
        hint.bytes = &modified;
        var checked = try tx.openAudited(a, io, tmp.dir, "home", config, hint, &report);
        defer checked.close();
        const expected: @TypeOf(report.verdict) = switch (damage) {
            0 => .wrong_policy,
            1 => .too_old,
            5 => .wrong_domain,
            6 => .invalid_image,
            else => .different_cut,
        };
        try e.expectEqual(expected, report.verdict);
        try e.expectEqual(0, report.tail_replayed);
        try e.expectEqual(4, report.selected);
        try e.expectError(error.Retired, checked.commit(access, admission));
        try checkBudget(&checked, 73, 0, 27);
    }
    // Remove an old dependency which is not read by either tail operation.
    // Even an intact external checkpoint must never mask that loss.
    {
        var store = try tx.open(a, io, tmp.dir, "home", config);
        defer store.close();
        const name = @import("arena.zig").hexName(before);
        try store.directory.data.dir.deleteFile(io, name[4..6].* ++ "/" ++ name);
    }
    report = .{};
    try e.expectError(error.Corrupt, tx.openAudited(a, io, tmp.dir, "home", config, audit, &report));
    try e.expectEqual(.full, report.verdict);
    try e.expectError(error.Corrupt, tx.open(a, io, tmp.dir, "home", config));
}
