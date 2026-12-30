//! RU-17 integration over independent home and authority transaction directories.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const g = t.grants;
const writer = @import("writer_fence.zig");
const Journal = @import("writer_witness.zig");
const handover = @import("register_handover.zig");
const slots = @import("transaction_slots.zig");
const restore = @import("restore_object.zig");
const codec = @import("replica_codec.zig");
const replica = @import("replica_check.zig");
const fixture = @import("replica_codec_test.zig");
const e = std.testing;
const a = e.allocator;
const io = e.io;

const scope: t.Scope = .{ .store_id = fixture.store_id, .tenant_id = @splat(1), .domain_id = @splat(2) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(3), .max_replies = 32 };
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = @splat(4), .authority = config.authority, .read = true, .write = true, .maintain = true };
const journal_scope: t.Scope = .{ .store_id = @splat(5), .tenant_id = @splat(6), .domain_id = @splat(7) };
const journal_config: tx.Config = .{ .scope = journal_scope, .epoch = 8, .authority = @splat(9), .max_replies = 128 };
const journal_access: tx.Access = .{ .scope = journal_scope, .epoch = journal_config.epoch, .client = @splat(10), .authority = journal_config.authority, .read = true, .write = true, .maintain = true };
const resource: g.ResourceKey = .{ .account_id = @splat(11), .unit_id = @splat(12) };
const seed: tx.Seed = .{ .resource = resource, .id = @splat(13), .maximum = 100 };
const reservation: t.Id = @splat(14);
const original = "register/committed";
const successor = "register/next";
const first_leaf = "atlas";
const second_leaf = "harbor";
const witness_leaf = "authority";
const spendable = [_]g.Allocation{.{
    .scope = scope,
    .resource = resource,
    .reservation_id = reservation,
    .parent_reservation_id = seed.id,
    .previous_generation = 1,
    .operation = .reserve,
    .quantity = 31,
}};

const Membership = struct {
    bytes: [codec.table_header_len + 3 * codec.row_len + codec.signature_len]u8 = undefined,
    table: replica.InForce = undefined,
    stamp: replica.TableStamp = undefined,

    fn init(self: *Membership) !void {
        const previous = try replica.tableFromDisk(fixture.store_id, &fixture.example_table);
        const admin = try fixture.Id.init("administrator");
        const version = previous.table.version() + 1;
        var rows: [3]codec.Row = undefined;
        for (&rows, 0..) |*row, i| row.* = try previous.table.row(i);
        // Both candidate homes are enrolled writer members in this profile.
        for (&rows) |*row| if (row.node.eql(fixture.name(second_leaf))) {
            row.role = .member;
        };
        const message = try codec.Table.encodeMessage(&self.bytes, .{
            .store_id = fixture.store_id,
            .version = version,
            .signed_by = admin.key,
            .admin_key = admin.key,
        }, &rows);
        @memcpy(self.bytes[message.len..], &(try admin.sign(message)));
        self.table = (try replica.checkTable(fixture.store_id, &self.bytes, .{ .admin_key = admin.key, .floor = previous.table.version() }, previous)).accepted;
        self.stamp = replica.TableStamp.fromTable(self.table);
    }
};

fn initialize(parent: std.Io.Dir, second: bool) !writer.Identity {
    try tx.createProtected(a, io, parent, first_leaf, config, &.{seed});
    if (second) try tx.createProtected(a, io, parent, second_leaf, config, &.{seed});
    try tx.create(a, io, parent, witness_leaf, journal_config, &.{});
    return (try tx.inspectProtected(a, io, parent, first_leaf, config)).identity;
}

fn request(serial: u64, hash: t.Hash) t.Commit {
    return .{ .scope = scope, .epoch = config.epoch, .client = access.client, .serial = serial, .reply = hash };
}

fn resolve(q: t.Commit) !t.Resolve {
    const raw = try tx.wire.encode(a, .{ .commit = q });
    defer a.free(raw);
    return .{ .scope = scope, .client = q.client, .serial = q.serial, .digest = tx.wire.digest(raw) };
}

fn exactRecord(store: *tx.Store, q: t.Commit, expected: []const u8) !void {
    const saved = (try store.resolve(access, try resolve(q))) orelse return error.MissingHistoricalReceipt;
    defer saved.deinit(a);
    try e.expect(saved.replayed);
    try e.expectEqual(q.serial, saved.generation);
    try e.expectEqualSlices(u8, expected, saved.bytes);
}

fn balances(store: *tx.Store) !void {
    const grant = (try store.balance(access, resource, seed.id)) orelse return error.MissingGrant;
    const pending = (try store.balance(access, resource, reservation)) orelse return error.MissingReservation;
    try e.expectEqual(69, grant.free);
    try e.expectEqual(31, grant.direct);
    try e.expectEqual(0, grant.spent);
    try e.expectEqual(31, pending.initial);
    try e.expectEqual(31, pending.free);
    try e.expectEqualDeep(@as(?t.Id, seed.id), pending.parent_reservation_id);
    try e.expectEqual(.open, pending.status);
}

const CatchUp = struct {
    origin: writer.Identity,
    reads: usize = 0,

    fn allow(context: *anyopaque, identity: writer.Identity, _: t.Hash) bool {
        const self: *CatchUp = @ptrCast(@alignCast(context));
        self.reads += 1;
        return std.meta.eql(self.origin, identity);
    }

    fn inputs(self: *CatchUp, donors: []const std.Io.Dir, budget: *restore.Budget) tx.CatchUp {
        return .{ .context = self, .allow = allow, .donors = donors, .budget = budget };
    }
};

const Boundary = struct {
    reached: bool = false,

    fn interrupt(context: *anyopaque, step: slots.Step) !void {
        if (step != .directory_sync) return;
        const self: *Boundary = @ptrCast(@alignCast(context));
        self.reached = true;
        return error.InjectedHandoverReplyLoss;
    }

    fn hook(self: *Boundary) slots.Hook {
        return .{ .context = self, .visit = interrupt };
    }
};

const StageQuota = struct {
    attempts: usize = 0,

    fn allow(_: *anyopaque, _: t.Id, _: t.Request) bool {
        return true;
    }

    fn inspect(_: *anyopaque, _: t.Id) bool {
        return true;
    }

    fn stage(context: *anyopaque, _: t.Id, _: usize) bool {
        const self: *StageQuota = @ptrCast(@alignCast(context));
        self.attempts += 1;
        return false;
    }

    fn policy(self: *StageQuota) tx.Policy {
        return .{ .context = self, .allow = allow, .allow_stage = stage, .allow_inspect = inspect };
    }
};

const Record = @import("register_record.zig").Record;
const offer = @import("register_offer.zig");
const register_id: t.Id = @splat(15);
const configuration: t.Digest = @splat(16);

const Host = struct {
    membership: *const Membership,
    active: codec.Name,
    candidate: ?codec.Name = null,
    takeover: bool = false,
    assignment_attempts: usize = 0,

    fn current(context: *anyopaque) !replica.InForce {
        const self: *const Host = @ptrCast(@alignCast(context));
        return self.membership.table;
    }

    fn allow(context: *anyopaque, node: codec.Name, key: t.Id, digest: t.Digest) bool {
        const self: *const Host = @ptrCast(@alignCast(context));
        return node.eql(self.active) and std.meta.eql(key, register_id) and std.meta.eql(digest, configuration);
    }

    fn permit(context: *anyopaque, attempt: Journal.Attempt) bool {
        const self: *Host = @ptrCast(@alignCast(context));
        if (attempt.operation == .acquire) {
            self.assignment_attempts += 1;
            const candidate = self.candidate orelse return false;
            if (!candidate.eql(self.active)) return false;
            if (attempt.previous_life != null and !self.takeover) return false;
        }
        return true;
    }

    fn register(self: *Host, store: *tx.Store, comptime node: []const u8) handover.Register {
        var caller = access;
        caller.client = @splat(if (std.mem.eql(u8, node, first_leaf)) @as(u8, 21) else @as(u8, 22));
        return .{
            .store = store,
            .access = caller,
            .configuration = configuration,
            .key = register_id,
            .node = fixture.name(node),
            .policy = .{ .context = self, .current = current, .allow = allow },
        };
    }

    fn witness(self: *Host, store: *tx.Store, identity: writer.Identity) !Journal.Witness {
        return Journal.Witness.init(store, journal_access, identity, .{ .context = self, .allow = permit });
    }

    fn open(self: *Host, parent: std.Io.Dir, comptime node: []const u8, protected: tx.Config, catch_up: ?tx.CatchUp) !tx.Store {
        self.candidate = fixture.name(node);
        defer self.candidate = null;
        if (catch_up) |inputs| return tx.openRecovering(a, io, parent, node, protected, inputs);
        return tx.open(a, io, parent, node, protected);
    }
};

fn gated(witness: *Journal.Witness) tx.Config {
    var result = config;
    result.writer = witness.authority();
    return result;
}

fn sign(statement: offer.Statement, comptime node: []const u8) !offer.Signed {
    const signer = try fixture.Id.init(node);
    const message = try statement.message();
    return .{ .statement = statement, .signature = try signer.sign(&message) };
}

fn attemptMissing(result: anyerror!tx.Store) !void {
    var store = result catch |err| switch (err) {
        error.Corrupt, error.FileNotFound => return,
        else => return err,
    };
    defer store.close();
    return error.ActivatedMissingHome;
}

// BEGIN VECTORS
const predictions =
    \\create 2 1 1 1 0
    \\write 3 2 1 2 0
    \\seal 4 3 1 2 1
    \\refuse 4 3 1 2 1
    \\replay 5 4 2 2 0
    \\update 6 5 2 3 0
    \\return 8 6 2 3 1
    \\accept 9 7 3 3 0
;
// END VECTORS

fn predict(rows: *std.mem.SplitIterator(u8, .scalar), label: []const u8, store: *const tx.Store, record: Record) !void {
    var buf: [128]u8 = undefined;
    const observed = try std.fmt.bufPrint(&buf, "{s} {d} {d} {d} {d} {d}", .{ label, store.directory.slot.generation, record.index, record.epoch, record.generation, @intFromBool(store.home_sealed) });
    try e.expectEqualStrings(rows.next() orelse return error.MissingPrediction, observed);
}

test "transaction register handover transfers a sealed cut and replays lost acceptance at the successor (Bend2)" {
    var rows = std.mem.splitScalar(u8, predictions, '\n');
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const identity = try initialize(tmp.dir, true);
    var membership: Membership = undefined;
    try membership.init();
    var host: Host = .{ .membership = &membership, .active = fixture.name(first_leaf) };

    var journal_store = try tx.open(a, io, tmp.dir, witness_leaf, journal_config);
    var journal_open = true;
    defer if (journal_open) journal_store.close();
    var witness = try host.witness(&journal_store, identity);
    try witness.enroll();
    const protected = gated(&witness);
    var first = try host.open(tmp.dir, first_leaf, protected, null);
    var first_open = true;
    defer if (first_open) first.close();

    var app = request(1, try first.stage(access, "durable application result and pending grant"));
    app.expected = &.{.{ .key = original, .generation = 0 }};
    app.writes = &.{.{ .key = original, .address = app.reply }};
    app.allocations = &spendable;
    const acknowledged = try first.commit(access, app);
    defer acknowledged.deinit(a);
    try balances(&first);

    const source = host.register(&first, first_leaf);
    const created = try source.create(1, try first.stage(access, "initial register value"));
    defer created.deinit(a);
    try e.expectEqual(1, created.record.epoch);
    try predict(&rows, "create", &first, created.record);
    const updated = try source.write(2, created.record, try first.stage(access, "last old-home value"));
    defer updated.deinit(a);
    try predict(&rows, "write", &first, updated.record);
    const sealed = try source.seal(3, updated.record, fixture.name(second_leaf));
    defer sealed.deinit(a);
    try e.expectEqual(.seal, sealed.record.action);
    try predict(&rows, "seal", &first, sealed.record);
    try e.expectEqual(fixture.name(second_leaf), sealed.record.recipient.?);
    try e.expectEqual(updated.record.generation, sealed.record.generation);
    try e.expectEqual(updated.record.index + 1, sealed.record.index);
    try e.expectError(error.HomeSealed, first.commit(access, request(2, app.reply)));
    try e.expectError(error.HomeSealed, first.stage(access, "new stage on the sealed home"));
    try e.expectError(error.HomeSealed, first.checkpoint(access, .{ .scope = scope, .generation = sealed.receipt.generation }));
    try e.expectError(error.HomeSealed, first.retire(source.access, .{ .scope = scope, .client = source.access.client, .through = 1, .expected_floor = 0 }));
    try e.expectError(error.HomeSealed, source.write(4, updated.record, created.record.value));
    try exactRecord(&first, app, acknowledged.bytes);

    const statement = try source.offer(sealed.record);
    try e.expectEqualDeep(first.directory.slot, statement.slot);
    try e.expectEqualDeep(membership.stamp, statement.membership);
    try e.expectEqual(identity.genesis, statement.genesis);
    try e.expectEqual(updated.record.value, statement.value);
    const signed = try offer.Signed.decode(&(try (try sign(statement, first_leaf)).encode()));
    const wrong_signature = try sign(statement, second_leaf);

    var stale_statement = statement;
    stale_statement.epoch += 1;
    const stale = try sign(stale_statement, first_leaf);
    var policy: CatchUp = .{ .origin = identity };
    var budget: restore.Budget = .{ .objects = 400, .bytes = 4 << 20 };
    const inputs = policy.inputs(&.{first.directory.data.dir}, &budget);

    host.active = fixture.name(second_leaf);
    host.takeover = true;
    {
        var second = try host.open(tmp.dir, second_leaf, protected, inputs);
        defer second.close();
        try e.expect(policy.reads > 0);
        try e.expectEqualDeep(statement.slot, second.directory.slot);
        const receiver = host.register(&second, second_leaf);
        try e.expectEqualDeep(sealed.record, (try receiver.current()).?);
        try balances(&second);
        try exactRecord(&second, app, acknowledged.bytes);
        try e.expectError(error.HomeSealed, second.commit(access, request(2, app.reply)));

        try e.expectError(error.BadSignature, receiver.accept(1, sealed.record, wrong_signature));
        try e.expectError(error.WrongOffer, receiver.accept(1, sealed.record, stale));
        try e.expectError(error.WrongRecipient, receiver.accept(1, updated.record, signed));
        try predict(&rows, "refuse", &second, (try receiver.current()).?);
        try e.expectEqualDeep(statement.slot, second.directory.slot);
        try e.expectEqualDeep(sealed.record, (try receiver.current()).?);

        // Independent assignment has already taken effect. The live stale
        // handle cannot start another write, and closing it cannot release
        // the successor's witness life.
        try e.expectError(error.WriterFenced, first.commit(access, request(2, app.reply)));
        first.close();
        first_open = false;
        var cut: Boundary = .{};
        second.hook = cut.hook();
        try e.expectError(error.OutcomeUnknown, receiver.accept(1, sealed.record, signed));
        try e.expect(cut.reached);
    }
    journal_store.close();
    journal_open = false;

    journal_store = try tx.open(a, io, tmp.dir, witness_leaf, journal_config);
    journal_open = true;
    witness = try host.witness(&journal_store, identity);
    var recovered = try host.open(tmp.dir, second_leaf, gated(&witness), null);
    defer recovered.close();
    const receiver = host.register(&recovered, second_leaf);
    var quota: StageQuota = .{};
    var replay_receiver = receiver;
    replay_receiver.access.home_epoch = sealed.record.epoch + 1;
    replay_receiver.access.policy = quota.policy();
    try e.expectError(error.AccessDenied, recovered.stage(replay_receiver.access, "outside the staging budget"));
    try e.expectEqual(1, quota.attempts);
    const accepted = try replay_receiver.accept(1, sealed.record, signed);
    defer accepted.deinit(a);
    try e.expectEqual(1, quota.attempts);
    try e.expect(accepted.receipt.replayed);
    try predict(&rows, "replay", &recovered, accepted.record);
    try e.expectEqual(.accept, accepted.record.action);
    try e.expectEqual(fixture.name(second_leaf), accepted.record.home);
    try e.expectEqual(sealed.record.epoch + 1, accepted.record.epoch);
    try e.expectEqual(sealed.record.index + 1, accepted.record.index);
    try e.expectEqual(sealed.record.generation, accepted.record.generation);
    try e.expectEqual(sealed.record.value, accepted.record.value);
    try e.expectEqualDeep(accepted.record, (try receiver.current()).?);
    try exactRecord(&recovered, app, acknowledged.bytes);
    const replay = try recovered.commit(access, app);
    defer replay.deinit(a);
    try e.expect(replay.replayed);
    try e.expectEqualSlices(u8, acknowledged.bytes, replay.bytes);
    try balances(&recovered);
    const history = try recovered.readAt(access, .{ .scope = scope, .generation = acknowledged.generation, .keys = &.{original}, .credit = 512 });
    defer history.deinit(a);
    try e.expectEqual(1, history.entries.len);
    try e.expectEqual(app.reply, history.entries[0].value.address.?);

    // Even a complete copy of the successor's cut cannot restore the old
    // home's witness authority. The host still assigns only the new node.
    var reverse: CatchUp = .{ .origin = identity };
    var reverse_budget: restore.Budget = .{ .objects = 400, .bytes = 4 << 20 };
    const reverse_inputs = reverse.inputs(&.{recovered.directory.data.dir}, &reverse_budget);
    try e.expectError(error.AccessDenied, host.open(tmp.dir, first_leaf, gated(&witness), reverse_inputs));
    try e.expect(reverse.reads > 0);

    try e.expectError(error.StaleEpoch, recovered.stage(access, successor));
    try e.expectError(error.StaleEpoch, recovered.commit(access, request(2, app.reply)));
    try e.expectError(error.StaleEpoch, recovered.retire(access, .{ .scope = scope, .client = access.client, .through = 1, .expected_floor = 0 }));
    try e.expectError(error.StaleEpoch, recovered.checkpoint(access, .{ .scope = scope, .generation = accepted.receipt.generation }));
    var fresh = access;
    fresh.home_epoch = accepted.record.epoch;
    const proposed = try recovered.stage(fresh, successor);
    try e.expectError(error.HomeSealed, receiver.accept(2, sealed.record, signed));
    try e.expectError(error.InvalidSuccessor, receiver.write(2, sealed.record, proposed));
    try e.expectEqualDeep(accepted.record, (try receiver.current()).?);
    const next = try receiver.write(2, accepted.record, proposed);
    defer next.deinit(a);
    try predict(&rows, "update", &recovered, next.record);
    try e.expectEqual(accepted.record.epoch, next.record.epoch);
    try e.expectEqual(accepted.record.index + 1, next.record.index);
    try e.expectEqual(accepted.record.generation + 1, next.record.generation);
    try e.expectEqual(proposed, next.record.value);
    try balances(&recovered);
    const new_app = try recovered.commit(fresh, request(2, proposed));
    defer new_app.deinit(a);
    try e.expect(!new_app.replayed);

    const resealed = try receiver.seal(3, next.record, fixture.name(first_leaf));
    defer resealed.deinit(a);
    try predict(&rows, "return", &recovered, resealed.record);
    try e.expectEqual(next.record.epoch, resealed.record.epoch);
    const return_to_origin = try receiver.offer(resealed.record);
    const return_offer = try sign(return_to_origin, second_leaf);
    try return_offer.verify(return_to_origin, membership.table);
    host.active = fixture.name(first_leaf);
    var returned = try host.open(tmp.dir, first_leaf, gated(&witness), reverse_inputs);
    defer returned.close();
    const again = host.register(&returned, first_leaf);
    const installed = try again.accept(4, resealed.record, return_offer);
    defer installed.deinit(a);
    try predict(&rows, "accept", &returned, installed.record);
    try e.expectEqual(null, rows.next());
    try e.expectError(error.WriterFenced, recovered.stage(fresh, "former home"));
    try e.expectError(error.StaleEpoch, returned.stage(fresh, "previous authority"));
    try balances(&returned);
    try exactRecord(&returned, app, acknowledged.bytes);
    const second_replay = try returned.commit(fresh, request(2, proposed));
    defer second_replay.deinit(a);
    try e.expect(second_replay.replayed);
    try e.expectEqualSlices(u8, new_app.bytes, second_replay.bytes);
}

test "transaction register handover keeps the old home fenced when the recipient directory is missing" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const identity = try initialize(tmp.dir, false);
    var membership: Membership = undefined;
    try membership.init();
    var host: Host = .{ .membership = &membership, .active = fixture.name(first_leaf) };
    var journal_store = try tx.open(a, io, tmp.dir, witness_leaf, journal_config);
    defer journal_store.close();
    var witness = try host.witness(&journal_store, identity);
    try witness.enroll();
    const protected = gated(&witness);

    var before: Record = undefined;
    {
        var store = try host.open(tmp.dir, first_leaf, protected, null);
        defer store.close();
        const source = host.register(&store, first_leaf);
        const created = try source.create(1, try store.stage(access, "unchanged on missing receiver"));
        defer created.deinit(a);
        before = created.record;
        var cut: Boundary = .{};
        store.hook = cut.hook();
        try e.expectError(error.OutcomeUnknown, source.seal(2, before, fixture.name(second_leaf)));
        try e.expect(cut.reached);
        try e.expectError(error.OutcomeUnknown, store.commit(access, request(1, before.value)));
    }

    var reopened = try host.open(tmp.dir, first_leaf, protected, null);
    defer reopened.close();
    const source = host.register(&reopened, first_leaf);
    const sealed = try source.seal(2, before, fixture.name(second_leaf));
    defer sealed.deinit(a);
    try e.expect(sealed.receipt.replayed);
    try e.expectEqual(.seal, sealed.record.action);
    const signed = try sign(try source.offer(sealed.record), first_leaf);
    try signed.verify(signed.statement, membership.table);

    const gate = witness.authority();
    const certified = try gate.current(gate.context, identity);
    try e.expectEqualDeep(signed.statement.slot, certified);
    const assignments = host.assignment_attempts;
    var policy: CatchUp = .{ .origin = identity };
    var budget: restore.Budget = .{ .objects = 400, .bytes = 4 << 20 };
    const inputs = policy.inputs(&.{reopened.directory.data.dir}, &budget);
    host.active = fixture.name(second_leaf);
    host.takeover = true;
    try attemptMissing(host.open(tmp.dir, second_leaf, protected, inputs));
    host.active = fixture.name(first_leaf);
    try e.expectEqual(0, policy.reads);
    try e.expectEqual(assignments, host.assignment_attempts);
    try e.expectEqualDeep(certified, try gate.current(gate.context, identity));
    try e.expectEqualDeep(sealed.record, (try source.current()).?);
    try e.expectError(error.HomeSealed, reopened.commit(access, request(1, before.value)));
}

test "transaction register handover reserves enough reply space to accept before sealing" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var limited = config;
    limited.max_replies = 2;
    try tx.createProtected(a, io, tmp.dir, first_leaf, limited, &.{});
    try tx.create(a, io, tmp.dir, witness_leaf, journal_config, &.{});
    const identity = (try tx.inspectProtected(a, io, tmp.dir, first_leaf, limited)).identity;
    var membership: Membership = undefined;
    try membership.init();
    var host: Host = .{ .membership = &membership, .active = fixture.name(first_leaf) };
    var journal_store = try tx.open(a, io, tmp.dir, witness_leaf, journal_config);
    defer journal_store.close();
    var witness = try host.witness(&journal_store, identity);
    try witness.enroll();
    limited.writer = witness.authority();
    var store = try host.open(tmp.dir, first_leaf, limited, null);
    defer store.close();
    const source = host.register(&store, first_leaf);
    const created = try source.create(1, try store.stage(access, "first value with one spare reply"));
    defer created.deinit(a);
    const cut = store.directory.slot;
    try e.expectError(error.ReplayFull, source.seal(2, created.record, fixture.name(second_leaf)));
    try e.expectEqualDeep(cut, store.directory.slot);
    try e.expectEqualDeep(created.record, (try source.current()).?);

    // The failed seal has consumed neither the remaining reply nor its serial.
    const written = try source.write(2, created.record, try store.stage(access, "second value"));
    defer written.deinit(a);
    try e.expectEqual(.write, written.record.action);
    try e.expectEqual(created.record.epoch, written.record.epoch);
    try e.expectEqual(cut.generation + 1, written.receipt.generation);
}

fn denyRawRegisterWrites(store: *tx.Store) !void {
    const prefix = "\x00rural/register/1/";
    const value = try store.stage(access, "raw register value");
    const fake: Record = .{
        .scope = scope,
        .key = register_id,
        .configuration = configuration,
        .home = fixture.name(first_leaf),
        .epoch = 1,
        .index = 1,
        .generation = 1,
        .value = value,
        .client = access.client,
        .serial = 1,
        .digest = @splat(18),
        .action = .create,
    };
    const encoded = try fake.encode();
    const record = try store.stage(access, &encoded);
    const fresh = request(1, value);
    var raw = fresh;
    raw.expected = &.{
        .{ .key = prefix ++ "head", .generation = 0 },
        .{ .key = original, .generation = 0 },
    };
    raw.writes = &.{
        .{ .key = prefix ++ "head", .address = record },
        .{ .key = original, .address = value },
    };
    try e.expectError(error.AccessDenied, store.commit(access, raw));
    inline for (.{ "record", "value", "evidence" }) |stream| {
        raw = fresh;
        const fact: t.Fact = .{ .stream = prefix ++ stream, .sequence = 1, .kind = 1, .schema = 1, .payload = record };
        raw.facts = &.{fact};
        try e.expectError(error.AccessDenied, store.commit(access, raw));
    }
    try e.expectEqual(0, store.directory.slot.generation);
    const ordinary = try store.commit(access, fresh);
    defer ordinary.deinit(a);
    try e.expectEqual(1, ordinary.generation);
}

test "transaction register handover denies raw register keys and facts with or without a writer witness" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const identity = try initialize(tmp.dir, false);
    try tx.create(a, io, tmp.dir, "plain", config, &.{});
    var plain = try tx.open(a, io, tmp.dir, "plain", config);
    defer plain.close();
    try denyRawRegisterWrites(&plain);

    var membership: Membership = undefined;
    try membership.init();
    var host: Host = .{ .membership = &membership, .active = fixture.name(first_leaf) };
    var journal_store = try tx.open(a, io, tmp.dir, witness_leaf, journal_config);
    defer journal_store.close();
    var witness = try host.witness(&journal_store, identity);
    try witness.enroll();
    var store = try host.open(tmp.dir, first_leaf, gated(&witness), null);
    defer store.close();
    try denyRawRegisterWrites(&store);
}
