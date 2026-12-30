//! RU-12 durable catalog tests. Provider custody and key access are simulated;
//! transaction publication, recovery, authorization and wire replay are real.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const slots = @import("transaction_slots.zig");
const dispatch = @import("transaction_dispatch.zig").dispatch;
const rotation = @import("rotation_journal.zig");

const e = std.testing;
const a = e.allocator;
const io = e.io;
const leaf = "rotation";
const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 32 };
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = @splat(5), .authority = config.authority, .read = true, .write = true, .maintain = true };
const catalog: t.Id = @splat(6);
const policy: t.Digest = @splat(7);
const name = "\x00rural/rotation/1/".* ++ catalog;

const evidence: rotation.Evidence = .{
    .source = @splat(8),
    .source_domain = @splat(9),
    .reader = @splat(10),
    .reader_domain = @splat(11),
    .receipt = @splat(12),
};

fn address(n: u8) t.Hash {
    return [_]u8{ 0x1e, 0x20 } ++ @as(t.Digest, @splat(n));
}

fn wrapper(version: u64) rotation.KeyRef {
    return .{ .id = @splat(13), .version = version };
}

fn item(number: u8, backup: bool) rotation.Item {
    var result: rotation.Item = .{
        .id = @splat(number),
        .backup = backup,
        .before = .{
            .scope = scope,
            .root = address(20),
            .generation = 2,
            .kind = .file,
            .class = .private,
            .representation = @splat(number + 30),
            .key = .{ .id = @splat(number + 40), .version = 1 },
            .part_size = 4096,
            .length = 8000,
        },
        .after = undefined,
        .prior_ciphertext = address(number + 50),
        .next_ciphertext = address(number + 70),
    };
    result.after = result.before;
    result.after.key.id = @splat(number + 60);
    result.after.representation = @splat(number + 70);
    return result;
}

const inventory = [_]rotation.Item{ item(1, false), item(2, true) };
const initial = rotation.Plan{
    .scope = scope,
    .id = catalog,
    .policy = policy,
    .revision = 1,
    .from_wrapper = wrapper(1),
    .to_wrapper = wrapper(2),
    .compromised = true,
    .items = &inventory,
};

const Authority = struct {
    plan: rotation.Plan,
    digest: t.Digest,
    present_wrapper: ?rotation.KeyRef = null,
    deny: bool = false,
    reject_item: ?t.Id = null,
    revoke_after: ?usize = null,
    visits: usize = 0,

    fn bound(plan: rotation.Plan) !Authority {
        return .{ .plan = plan, .digest = try plan.digest() };
    }

    fn allow(ctx: *anyopaque, check: rotation.Check) bool {
        const self: *const Authority = @ptrCast(@alignCast(ctx));
        return !self.deny and check.scope.eql(scope) and std.meta.eql(check.catalog, catalog) and
            std.meta.eql(check.principal, access.client) and check.revision == self.plan.revision and
            std.meta.eql(check.plan, self.digest) and std.meta.eql(check.policy, policy);
    }

    fn verify(ctx: *anyopaque, check: rotation.Check, row: rotation.Item) !void {
        const self: *Authority = @ptrCast(@alignCast(ctx));
        if (!allow(ctx, check) or !std.meta.eql(check.evidence, @as(?rotation.Evidence, evidence)))
            return error.EvidenceUnavailable;
        const expected = if (check.successor) self.plan.to_wrapper else self.plan.from_wrapper;
        if (!std.meta.eql(self.present_wrapper, @as(?rotation.KeyRef, expected))) return error.KeyUnavailable;
        if (std.meta.eql(self.reject_item, @as(?t.Id, row.id))) return error.MissingBackup;
        for (self.plan.items) |member| {
            if (std.meta.eql(row, member)) break;
        } else return error.IncompleteInventory;
        self.visits += 1;
        if (self.revoke_after == self.visits) self.deny = true;
    }

    fn journal(self: *Authority, store: *tx.Store) rotation.Journal {
        return .{ .store = store, .access = access, .authority = .{ .context = self, .allow = allow, .verify = verify } };
    }
};

const Boundary = struct {
    reached: bool = false,

    fn interrupt(ctx: *anyopaque, step: slots.Step) !void {
        if (step != .directory_sync) return;
        const self: *Boundary = @ptrCast(@alignCast(ctx));
        self.reached = true;
        return error.LostRotationReply;
    }
};

fn assertReceipt(store: *tx.Store, serial: u64, step: rotation.Step, tip: rotation.Tip, exact: tx.Result) !void {
    const payload = tip.address orelse return error.MissingRotationRecord;
    const commit: t.Commit = .{
        .scope = scope,
        .client = access.client,
        .epoch = access.epoch,
        .serial = serial,
        .expected = &.{.{ .key = &name, .generation = step.prior.generation, .address = step.prior.address }},
        .writes = &.{.{ .key = &name, .address = payload }},
        .facts = &.{.{ .stream = &name, .sequence = tip.generation, .kind = @intFromEnum(step.phase), .schema = 1, .payload = payload }},
        .reply = payload,
    };
    const request = try tx.wire.encode(a, .{ .commit = commit });
    defer a.free(request);
    const resolve = try tx.wire.encode(a, .{ .resolve = .{
        .scope = scope,
        .client = access.client,
        .serial = serial,
        .digest = tx.wire.digest(request),
    } });
    defer a.free(resolve);
    const result = try dispatch(a, store, access, resolve);
    defer a.free(result);
    try e.expect(result.len > 120);
    try e.expectEqualSlices(u8, "RTO1", result[0..4]);
    try e.expectEqualSlices(u8, exact.bytes, result);
}

fn loseAndReplay(parent: std.Io.Dir, authority: *Authority, serial: u64, step: rotation.Step) !rotation.Tip {
    const before_verify = authority.visits;
    {
        var store = try tx.open(a, io, parent, leaf, config);
        defer store.close();
        var boundary: Boundary = .{};
        store.hook = .{ .context = &boundary, .visit = Boundary.interrupt };
        try e.expectError(error.OutcomeUnknown, authority.journal(&store).advance(serial, authority.plan, step));
        try e.expect(boundary.reached);
        try e.expectError(error.OutcomeUnknown, authority.journal(&store).tip(catalog));
    }
    const after_verify = authority.visits;
    try e.expectEqual(before_verify + if (step.evidence != null) authority.plan.items.len else 0, after_verify);
    var store = try tx.open(a, io, parent, leaf, config);
    defer store.close();
    const journal = authority.journal(&store);
    const tip = try journal.tip(catalog);
    try e.expectEqual(step.prior.generation + 1, tip.generation);
    const result = try journal.advance(serial, authority.plan, step);
    defer result.deinit(a);
    try e.expect(result.replayed);
    try e.expectEqual(serial, result.generation);
    try e.expectEqual(after_verify, authority.visits);
    try assertReceipt(&store, serial, step, tip, result);
    try e.expectEqualDeep(tip, try journal.tip(catalog));
    return tip;
}

fn advance(journal: rotation.Journal, serial: u64, plan: rotation.Plan, step: rotation.Step) !rotation.Tip {
    const result = try journal.advance(serial, plan, step);
    defer result.deinit(a);
    try e.expect(!result.replayed);
    const tip = try journal.tip(catalog);
    try e.expectEqual(step.prior.generation + 1, tip.generation);
    return tip;
}

test "custody rotation journal lost replies reopen and replay all promotion phases without new provider work" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var authority = try Authority.bound(initial);
    authority.present_wrapper = initial.to_wrapper;
    const staged = try loseAndReplay(tmp.dir, &authority, 1, .{ .phase = .staged, .prior = .{} });
    const verified = try loseAndReplay(tmp.dir, &authority, 2, .{ .phase = .verified, .prior = staged, .evidence = evidence });
    const promoted = try loseAndReplay(tmp.dir, &authority, 3, .{ .phase = .promoted, .prior = verified, .evidence = evidence });
    const retired = try loseAndReplay(tmp.dir, &authority, 4, .{ .phase = .retired, .prior = promoted, .evidence = evidence });
    try e.expectEqual(inventory.len * 3, authority.visits);

    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    const journal = authority.journal(&store);
    try e.expectError(error.StaleCatalog, journal.restore(catalog, promoted, evidence));
    try e.expectEqualDeep(initial.to_wrapper, try journal.restore(catalog, retired, evidence));
    authority.present_wrapper = initial.from_wrapper;
    try e.expectError(error.KeyUnavailable, journal.restore(catalog, retired, evidence));
    authority.present_wrapper = initial.to_wrapper;
    const retry = try journal.advance(2, initial, .{ .phase = .verified, .prior = staged, .evidence = evidence });
    defer retry.deinit(a);
    try e.expect(retry.replayed);
    try assertReceipt(&store, 2, .{ .phase = .verified, .prior = staged, .evidence = evidence }, verified, retry);
    var changed = evidence;
    changed.receipt[0] ^= 1;
    try e.expectError(error.OperationConflict, journal.advance(2, initial, .{ .phase = .verified, .prior = staged, .evidence = changed }));
    try e.expectEqualDeep(retired, try journal.tip(catalog));
}

test "custody rotation journal abandoned verification remains on original wrapper across lost reply" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var authority = try Authority.bound(initial);
    authority.present_wrapper = initial.to_wrapper;
    var verified: rotation.Tip = undefined;
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        const journal = authority.journal(&store);
        const staged = try advance(journal, 1, initial, .{ .phase = .staged, .prior = .{} });
        verified = try advance(journal, 2, initial, .{ .phase = .verified, .prior = staged, .evidence = evidence });
        try e.expectError(error.KeyUnavailable, journal.restore(catalog, verified, evidence));
        authority.present_wrapper = initial.from_wrapper;
        try e.expectEqualDeep(initial.from_wrapper, try journal.restore(catalog, verified, evidence));
    }
    const abandoned = try loseAndReplay(tmp.dir, &authority, 3, .{ .phase = .abandoned, .prior = verified });

    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    var journal = authority.journal(&store);
    try e.expectError(error.StaleCatalog, journal.restore(catalog, verified, evidence));
    try e.expectEqualDeep(initial.from_wrapper, try journal.restore(catalog, abandoned, evidence));
    try e.expectError(error.InvalidTransition, journal.advance(4, initial, .{ .phase = .promoted, .prior = abandoned, .evidence = evidence }));

    var replacement = initial;
    replacement.revision = 2;
    replacement.from_wrapper = initial.to_wrapper;
    replacement.to_wrapper = wrapper(3);
    authority = try Authority.bound(replacement);
    journal = authority.journal(&store);
    try e.expectError(error.WrongPredecessor, journal.advance(4, replacement, .{ .phase = .staged, .prior = abandoned }));
    replacement.from_wrapper = initial.from_wrapper;
    authority = try Authority.bound(replacement);
    _ = try advance(journal, 4, replacement, .{ .phase = .staged, .prior = abandoned });
}

test "custody rotation journal checks current policy and all required recoveries before changing custody" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    var authority = try Authority.bound(initial);
    const journal = authority.journal(&store);

    var incomplete = initial;
    incomplete.items = inventory[0..1];
    try e.expectError(error.AccessDenied, journal.advance(1, incomplete, .{ .phase = .staged, .prior = .{} }));
    try e.expectEqualDeep(rotation.Tip{}, try journal.tip(catalog));
    const staged = try advance(journal, 1, initial, .{ .phase = .staged, .prior = .{} });
    try e.expectError(error.InvalidTransition, journal.advance(2, initial, .{ .phase = .retired, .prior = staged, .evidence = evidence }));
    var shared_domain = evidence;
    shared_domain.reader_domain = shared_domain.source_domain;
    try e.expectError(error.NotIndependent, journal.advance(2, initial, .{ .phase = .verified, .prior = staged, .evidence = shared_domain }));
    const verify: rotation.Step = .{ .phase = .verified, .prior = staged, .evidence = evidence };
    try e.expectError(error.KeyUnavailable, journal.advance(2, initial, verify));
    authority.present_wrapper = initial.to_wrapper;
    authority.reject_item = inventory[1].id;
    try e.expectError(error.MissingBackup, journal.advance(2, initial, verify));
    try e.expectEqualDeep(staged, try journal.tip(catalog));

    authority.reject_item = null;
    authority.revoke_after = authority.visits + 1;
    try e.expectError(error.AccessDenied, journal.advance(2, initial, verify));
    try e.expectEqualDeep(staged, try journal.tip(catalog));
    authority.deny = false;
    authority.revoke_after = null;
    const verified = try advance(journal, 2, initial, verify);
    const visits = authority.visits;
    authority.deny = true;
    const promote: rotation.Step = .{ .phase = .promoted, .prior = verified, .evidence = evidence };
    try e.expectError(error.AccessDenied, journal.advance(3, initial, promote));
    try e.expectError(error.AccessDenied, journal.advance(2, initial, verify));
    try e.expectError(error.AccessDenied, journal.restore(catalog, verified, evidence));
    try e.expectEqual(visits, authority.visits);
    try e.expectEqualDeep(verified, try journal.tip(catalog));

    authority.deny = false;
    var altered = promote;
    altered.evidence.?.receipt[0] ^= 1;
    try e.expectError(error.InvalidEvidence, journal.advance(3, initial, altered));
    const promoted = try advance(journal, 3, initial, promote);
    authority.reject_item = inventory[1].id;
    try e.expectError(error.MissingBackup, journal.advance(4, initial, .{ .phase = .retired, .prior = promoted, .evidence = evidence }));
    try e.expectError(error.InvalidTransition, journal.advance(4, initial, .{ .phase = .abandoned, .prior = promoted }));
    try e.expectEqualDeep(promoted, try journal.tip(catalog));
}

test "custody rotation journal subsequent revisions carry current live and backup ciphertext" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    var authority = try Authority.bound(initial);
    authority.present_wrapper = initial.to_wrapper;
    const journal = authority.journal(&store);
    const staged = try advance(journal, 1, initial, .{ .phase = .staged, .prior = .{} });
    const verified = try advance(journal, 2, initial, .{ .phase = .verified, .prior = staged, .evidence = evidence });
    const promoted = try advance(journal, 3, initial, .{ .phase = .promoted, .prior = verified, .evidence = evidence });
    const retired = try advance(journal, 4, initial, .{ .phase = .retired, .prior = promoted, .evidence = evidence });

    var items = inventory;
    for (&items) |*row| {
        row.before = row.after;
        row.prior_ciphertext = row.next_ciphertext;
    }
    var next = initial;
    next.revision = 2;
    next.from_wrapper = initial.to_wrapper;
    next.to_wrapper = wrapper(3);
    next.compromised = false;
    next.items = items[0..1];
    authority = try Authority.bound(next);
    const step: rotation.Step = .{ .phase = .staged, .prior = retired };
    try e.expectError(error.IncompleteInventory, journal.advance(5, next, step));

    // Model a host that approves a stale but complete list. The journal's
    // own predecessor check must stop the previous backup from resurfacing.
    const current_backup = items[1];
    items[1] = inventory[1];
    items[1].after = items[1].before;
    items[1].next_ciphertext = items[1].prior_ciphertext;
    next.items = &items;
    authority = try Authority.bound(next);
    try e.expectError(error.IncompleteInventory, journal.advance(5, next, step));
    try e.expectEqualDeep(retired, try journal.tip(catalog));
    items[1] = current_backup;
    authority = try Authority.bound(next);
    authority.present_wrapper = next.from_wrapper;
    const next_staged = try advance(journal, 5, next, step);
    try e.expectError(error.StaleCatalog, journal.restore(catalog, retired, evidence));
    try e.expectEqualDeep(next.from_wrapper, try journal.restore(catalog, next_staged, evidence));
}

test "custody rotation journal neutral and wire commits cannot forge protected keys or facts" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{});
    var store = try tx.open(a, io, tmp.dir, leaf, config);
    defer store.close();
    const fake_payload = try store.stage(access, "forged catalog step");
    var q: t.Commit = .{ .scope = scope, .client = access.client, .epoch = access.epoch, .serial = 1, .reply = fake_payload };
    q.expected = &.{.{ .key = &name, .generation = 0 }};
    q.writes = &.{.{ .key = &name, .address = fake_payload }};
    try e.expectError(error.AccessDenied, store.commit(access, q));
    const direct = try tx.wire.encode(a, .{ .commit = q });
    defer a.free(direct);
    try e.expectError(error.AccessDenied, dispatch(a, &store, access, direct));

    q.expected = &.{};
    q.writes = &.{};
    q.facts = &.{.{ .stream = &name, .sequence = 1, .kind = @intFromEnum(rotation.Phase.staged), .schema = 1, .payload = fake_payload }};
    const wire = try tx.wire.encode(a, .{ .commit = q });
    defer a.free(wire);
    try e.expectError(error.AccessDenied, dispatch(a, &store, access, wire));

    var authority = try Authority.bound(initial);
    const journal = authority.journal(&store);
    try e.expectEqualDeep(rotation.Tip{}, try journal.tip(catalog));
    const step: rotation.Step = .{ .phase = .staged, .prior = .{} };
    const tip = try advance(journal, 1, initial, step);
    const exact = try journal.advance(1, initial, step);
    defer exact.deinit(a);
    try assertReceipt(&store, 1, step, tip, exact);
}
