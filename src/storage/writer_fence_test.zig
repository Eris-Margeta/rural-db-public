//! RU-11 store integration through two independently locked directories.
//! The synthetic witness models independent authority and its atomic CAS.
//! It has no reference to either writer handle or their writable files.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const g = t.grants;
const fence = @import("writer_fence.zig");
const slots = @import("transaction_slots.zig");
const restore = @import("restore_object.zig");
const e = std.testing;
const a = e.allocator;
const io = e.io;

const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const plain: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 32 };
const access: tx.Access = .{ .scope = scope, .epoch = plain.epoch, .client = @splat(5), .authority = plain.authority, .read = true, .write = true, .maintain = true };
const resource: g.ResourceKey = .{ .account_id = @splat(6), .unit_id = @splat(7), .location = .{ .device = @splat(8) } };
const seed: tx.Seed = .{ .resource = resource, .id = @splat(9), .maximum = 100 };
const reservation: t.Id = @splat(10);
const key = "writer/result";

const Witness = struct {
    mutex: std.Io.Mutex = .init,
    identity: ?fence.Identity = null,
    certified: ?slots.Slot = null,
    owner: ?t.Id = null,
    current_calls: usize = 0,
    acquire_calls: usize = 0,
    decisions: usize = 0,
    mode: enum { regular, lose_before, lose_after } = .regular,

    fn config(self: *Witness) tx.Config {
        var result = plain;
        result.writer = .{ .context = self, .current = current, .acquire = acquire, .check = check, .decide = decide, .release = release };
        return result;
    }

    fn current(context: *anyopaque, identity: fence.Identity) !slots.Slot {
        const self: *Witness = @ptrCast(@alignCast(context));
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.current_calls += 1;
        if (self.identity) |known| {
            if (!std.meta.eql(identity, known)) return error.TestWrongIdentity;
        } else {
            self.identity = identity;
            self.certified = .{ .scope = identity.scope, .epoch = identity.epoch, .generation = 0, .descriptor = identity.genesis, .previous = null };
        }
        return self.certified.?;
    }

    fn acquire(context: *anyopaque, identity: fence.Identity, certified: slots.Slot, life: t.Id) !void {
        const self: *Witness = @ptrCast(@alignCast(context));
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.acquire_calls += 1;
        if (!std.meta.eql(self.identity, @as(?fence.Identity, identity))) return error.TestWrongIdentity;
        if (!std.meta.eql(self.certified, @as(?slots.Slot, certified))) return error.TestWrongPredecessor;
        if (self.owner != null) return error.WitnessBusy;
        if (std.mem.allEqual(u8, &life, 0)) return error.TestMissingLife;
        self.owner = life;
    }

    fn check(context: *anyopaque, identity: fence.Identity, certified: slots.Slot, life: t.Id) !bool {
        const self: *Witness = @ptrCast(@alignCast(context));
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return self.owns(identity, certified, life);
    }

    fn owns(self: *const Witness, identity: fence.Identity, certified: slots.Slot, life: t.Id) bool {
        return std.meta.eql(self.identity, @as(?fence.Identity, identity)) and
            std.meta.eql(self.certified, @as(?slots.Slot, certified)) and
            std.meta.eql(self.owner, @as(?t.Id, life));
    }

    fn decide(context: *anyopaque, identity: fence.Identity, certified: slots.Slot, life: t.Id, next: slots.Slot) !void {
        const self: *Witness = @ptrCast(@alignCast(context));
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (!self.owns(identity, certified, life)) return error.TestWrongPredecessor;
        if (!next.scope.eql(identity.scope) or next.epoch != identity.epoch or next.generation != certified.generation + 1 or
            !std.meta.eql(next.previous, @as(?t.Hash, certified.descriptor))) return error.TestWrongSuccessor;
        if (self.mode == .lose_before) return error.TestLostDecision;
        self.certified = next;
        self.decisions += 1;
        if (self.mode == .lose_after) return error.TestLostDecision;
    }

    fn release(context: *anyopaque, identity: fence.Identity, life: t.Id) void {
        const self: *Witness = @ptrCast(@alignCast(context));
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (std.meta.eql(self.identity, @as(?fence.Identity, identity)) and std.meta.eql(self.owner, @as(?t.Id, life))) self.owner = null;
    }

    fn handoff(self: *Witness, life: t.Id) !void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        try e.expectEqualDeep(self.owner, @as(?t.Id, life));
        self.owner = null;
    }
};

const reserve = [_]g.Allocation{.{
    .scope = scope,
    .resource = resource,
    .parent_reservation_id = seed.id,
    .reservation_id = reservation,
    .operation = .reserve,
    .previous_generation = 1,
    .quantity = 31,
}};

fn request(serial: u64, hash: t.Hash) t.Commit {
    return .{ .scope = scope, .epoch = plain.epoch, .client = access.client, .serial = serial, .reply = hash };
}

fn query(q: t.Commit) !t.Resolve {
    const raw = try tx.wire.encode(a, .{ .commit = q });
    defer a.free(raw);
    return .{ .scope = q.scope, .client = q.client, .serial = q.serial, .digest = tx.wire.digest(raw) };
}

fn expectGrant(store: *tx.Store, free: u64, held: u64) !void {
    const row = (try store.balance(access, resource, seed.id)) orelse return error.TestMissingGrant;
    try e.expectEqual(free, row.free);
    try e.expectEqual(held, row.direct);
    try e.expectEqual(0, row.spent);
    try e.expectEqual(seed.maximum, row.free + row.direct + row.spent);
}

const CatchUpPolicy = struct {
    origin: fence.Identity,
    denied: ?t.Hash = null,
    saw_denial: bool = false,

    fn allow(context: *anyopaque, identity: fence.Identity, hash: t.Hash) bool {
        const self: *CatchUpPolicy = @ptrCast(@alignCast(context));
        if (!std.meta.eql(identity, self.origin)) return false;
        if (self.denied) |address| if (std.meta.eql(address, hash)) {
            self.saw_denial = true;
            return false;
        };
        return true;
    }
};

test "transaction writer fence requires a matching profile and exclusive life after prefix recovery" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var witness: Witness = .{};
    const protected = witness.config();
    try tx.create(a, io, tmp.dir, "first", protected, &.{seed});
    try tx.createProtected(a, io, tmp.dir, "second", plain, &.{seed});
    try tx.create(a, io, tmp.dir, "ordinary", plain, &.{seed});
    try e.expectError(error.WriterRequired, tx.open(a, io, tmp.dir, "first", plain));
    try e.expectError(error.ConfigurationMismatch, tx.open(a, io, tmp.dir, "ordinary", protected));
    try e.expectEqual(0, witness.acquire_calls);
    const local_first = try tx.inspectProtected(a, io, tmp.dir, "first", protected);
    const local_second = try tx.inspectProtected(a, io, tmp.dir, "second", plain);
    try e.expectEqualDeep(local_first, local_second);
    try e.expectEqual(0, local_second.slot.generation);
    try e.expectEqual(0, witness.current_calls);

    var first = try tx.open(a, io, tmp.dir, "first", protected);
    var first_open = true;
    defer if (first_open) first.close();
    const first_life = first.life;
    try e.expectEqualDeep(@as(?t.Id, first_life), witness.owner);
    try e.expectError(error.WitnessBusy, tx.open(a, io, tmp.dir, "second", protected));

    var q = request(1, try first.stage(access, "approved decision"));
    q.expected = &.{.{ .key = key, .generation = 0 }};
    q.writes = &.{.{ .key = key, .address = q.reply }};
    q.allocations = &reserve;
    const accepted = try first.commit(access, q);
    defer accepted.deinit(a);
    try expectGrant(&first, 69, 31);
    const acquire_calls = witness.acquire_calls;
    try e.expectError(error.Corrupt, tx.open(a, io, tmp.dir, "second", protected));
    try e.expectEqual(acquire_calls, witness.acquire_calls);

    var permissions: CatchUpPolicy = .{ .origin = witness.identity.?, .denied = q.reply };
    var budget: restore.Budget = .{ .objects = 150, .bytes = 1 << 20 };
    const catch_up: tx.CatchUp = .{ .donors = &.{first.directory.data.dir}, .budget = &budget, .context = &permissions, .allow = CatchUpPolicy.allow };
    try e.expectError(error.AccessDenied, tx.openRecovering(a, io, tmp.dir, "second", protected, catch_up));
    try e.expect(permissions.saw_denial);
    try e.expectEqual(acquire_calls, witness.acquire_calls);
    permissions.denied = null;
    try e.expectError(error.WitnessBusy, tx.openRecovering(a, io, tmp.dir, "second", protected, catch_up));
    try witness.handoff(first_life);
    var second = try tx.open(a, io, tmp.dir, "second", protected);
    defer second.close();
    try e.expect(!std.meta.eql(first_life, second.life));
    try e.expectEqualDeep(@as(?t.Id, second.life), witness.owner);
    try e.expectEqualDeep(first.directory.slot, second.directory.slot);
    try expectGrant(&second, 69, 31);
    const value = try second.readAt(access, .{ .scope = scope, .generation = 1, .keys = &.{key}, .credit = 512 });
    defer value.deinit(a);
    try e.expectEqual(1, value.entries.len);
    try e.expectEqualDeep(@as(?t.Hash, q.reply), value.entries[0].value.address);
    var replay = (try second.resolve(access, try query(q))) orelse return error.TestMissingReceipt;
    defer replay.deinit(a);
    try e.expectEqualSlices(u8, accepted.bytes, replay.bytes);

    try e.expectError(error.WriterFenced, first.describe(access, .{ .scope = scope }));
    try e.expectError(error.OutcomeUnknown, first.commit(access, q));
    try e.expectError(error.OutcomeUnknown, first.balance(access, resource, seed.id));
    first.close();
    first_open = false;
    try e.expectEqualDeep(@as(?t.Id, second.life), witness.owner);
    const next = try second.commit(access, request(2, try second.stage(access, "new holder only")));
    defer next.deinit(a);
    try e.expectEqual(2, next.generation);
    try e.expectEqual(2, witness.decisions);
}

const SlotCut = struct {
    witness: *Witness,
    observed_decision: bool = false,

    fn interrupt(context: *anyopaque, step: slots.Step) !void {
        const self: *SlotCut = @ptrCast(@alignCast(context));
        if (step != .write) return;
        self.observed_decision = self.witness.certified.?.generation == 1;
        return error.TestLocalSlotCut;
    }
};

test "transaction writer fence recovers certified lost decisions without charging a reservation twice" {
    const Cause = enum { before_decision, after_decision, before_local_slot };
    for ([_]Cause{ .before_decision, .after_decision, .before_local_slot }) |cause| {
        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        var witness: Witness = .{};
        const protected = witness.config();
        try tx.create(a, io, tmp.dir, "recover", protected, &.{seed});
        var q: t.Commit = undefined;
        {
            var store = try tx.open(a, io, tmp.dir, "recover", protected);
            defer store.close();
            q = request(1, try store.stage(access, "effect with one reservation"));
            q.allocations = &reserve;
            var cut: SlotCut = .{ .witness = &witness };
            switch (cause) {
                .before_decision => witness.mode = .lose_before,
                .after_decision => witness.mode = .lose_after,
                .before_local_slot => store.hook = .{ .context = &cut, .visit = SlotCut.interrupt },
            }
            try e.expectError(error.OutcomeUnknown, store.commit(access, q));
            try e.expectError(error.OutcomeUnknown, store.resolve(access, try query(q)));
            try e.expectEqual(0, (try slots.load(io, store.directory.dir, scope, plain.epoch)).generation);
            try e.expectEqual(cause == .before_local_slot, cut.observed_decision);
            try e.expectEqual(if (cause == .before_decision) @as(u64, 0) else @as(u64, 1), witness.certified.?.generation);
        }

        witness.mode = .regular;
        const checks = witness.current_calls;
        const local = try tx.inspectProtected(a, io, tmp.dir, "recover", protected);
        try e.expectEqual(0, local.slot.generation);
        try e.expectEqual(0, local.live_replies);
        try e.expectEqual(checks, witness.current_calls);
        var reopened = try tx.open(a, io, tmp.dir, "recover", protected);
        defer reopened.close();
        try e.expectEqualDeep(witness.certified.?, reopened.directory.slot);
        if (cause == .before_decision) {
            try expectGrant(&reopened, 100, 0);
            try e.expectEqual(null, try reopened.resolve(access, try query(q)));
            const first = try reopened.commit(access, q);
            defer first.deinit(a);
            try e.expect(!first.replayed);
        } else {
            try expectGrant(&reopened, 69, 31);
        }
        const answer = (try reopened.resolve(access, try query(q))) orelse return error.TestMissingReceipt;
        defer answer.deinit(a);
        try e.expectEqual(1, answer.generation);
        const retry = try reopened.commit(access, q);
        defer retry.deinit(a);
        try e.expect(retry.replayed);
        try e.expectEqualSlices(u8, answer.bytes, retry.bytes);
        try e.expectEqual(1, witness.decisions);
        try expectGrant(&reopened, 69, 31);
    }
}

test "transaction writer fence rejects independently valid conflicting historical predecessors" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var local: Witness = .{};
    var history: Witness = .{};
    const local_config = local.config();
    const history_config = history.config();
    try tx.create(a, io, tmp.dir, "local", local_config, &.{seed});
    try tx.create(a, io, tmp.dir, "witnessed", history_config, &.{seed});
    {
        var first = try tx.open(a, io, tmp.dir, "local", local_config);
        defer first.close();
        const result = try first.commit(access, request(1, try first.stage(access, "local divergent decision")));
        defer result.deinit(a);
    }
    {
        var approved = try tx.open(a, io, tmp.dir, "witnessed", history_config);
        defer approved.close();
        const result = try approved.commit(access, request(1, try approved.stage(access, "independent divergent decision")));
        defer result.deinit(a);
        try e.expect(!std.meta.eql(local.certified.?.descriptor, history.certified.?.descriptor));
        try e.expectError(error.DivergentHistory, tx.open(a, io, tmp.dir, "local", history_config));
        for ([_]u64{ 2, 3 }) |serial| {
            const suffix = try approved.commit(access, request(serial, try approved.stage(access, "later independent decision")));
            defer suffix.deinit(a);
        }
        var permissions: CatchUpPolicy = .{ .origin = history.identity.? };
        var budget: restore.Budget = .{ .objects = 150, .bytes = 1 << 20 };
        const catch_up: tx.CatchUp = .{ .donors = &.{approved.directory.data.dir}, .budget = &budget, .context = &permissions, .allow = CatchUpPolicy.allow };
        const acquire_calls = history.acquire_calls;
        try e.expectError(error.DivergentHistory, tx.openRecovering(a, io, tmp.dir, "local", history_config, catch_up));
        try e.expectEqual(acquire_calls, history.acquire_calls);
    }
    const dir = try tmp.dir.openDir(io, "local", .{});
    defer dir.close(io);
    try e.expectEqualDeep(local.certified.?, try slots.load(io, dir, scope, plain.epoch));
}

// Predictions from spec/bend2/writer/Vectors.bend. The authority column
// selects recovery even when the candidate's published slot is still old.
const predictions =
    // BEGIN VECTORS
    \\before_decision 31 1 0 0 2 0 0 100 0 0 1 69 31 1
    \\after_decision 31 1 0 1 2 1 1 69 31 1 1 69 31 1
    \\write 31 1 0 1 2 1 1 69 31 1 1 69 31 1
    \\file_sync 31 1 0 1 2 1 1 69 31 1 1 69 31 1
    \\rename 31 1 1 1 2 1 1 69 31 1 1 69 31 1
    \\directory_sync 31 1 1 1 2 1 1 69 31 1 1 69 31 1
    \\lost_reply 31 1 1 1 1 1 1 69 31 1 1 69 31 1
    \\before_decision 1 1 0 0 2 0 0 100 0 0 1 99 1 1
    \\lost_reply 100 1 1 1 1 1 1 0 100 1 1 0 100 1
    // END VECTORS
;

const AuthorityJournal = @import("writer_witness.zig");
const receipt = @import("transaction_outcome.zig");
const arena = @import("arena.zig");
const witness_scope: t.Scope = .{ .store_id = @splat(21), .tenant_id = @splat(22), .domain_id = @splat(23) };
const witness_config: tx.Config = .{ .scope = witness_scope, .epoch = 8, .authority = @splat(24), .max_replies = 32 };
const witness_access: tx.Access = .{ .scope = witness_scope, .epoch = witness_config.epoch, .client = @splat(25), .authority = witness_config.authority, .read = true, .write = true, .maintain = true };
const candidate_leaf = "candidate";
const witness_leaf = "authority";
const Answer = enum(u64) { absent, saved, unknown };
const Cut = enum { before_decision, after_decision, write, file_sync, rename, directory_sync, lost_reply };
const Balance = struct { generation: u64, free: u64, held: u64 };

const Reader = struct {
    fields: std.mem.TokenIterator(u8, .scalar),

    fn number(self: *Reader) !u64 {
        return std.fmt.parseInt(u64, self.fields.next() orelse return error.BadWriterVector, 10);
    }

    fn answer(self: *Reader) !Answer {
        return std.enums.fromInt(Answer, try self.number()) orelse error.BadWriterVector;
    }

    fn flag(self: *Reader) !bool {
        return switch (try self.number()) {
            0 => false,
            1 => true,
            else => error.BadWriterVector,
        };
    }

    fn balance(self: *Reader) !Balance {
        return .{ .generation = try self.number(), .free = try self.number(), .held = try self.number() };
    }
};

const Prediction = struct {
    cut: Cut,
    amount: u64,
    intended: u64,
    local_slot: u64,
    certified: u64,
    live: Answer,
    recovered_answer: Answer,
    recovered: Balance,
    replayed: bool,
    final: Balance,
    decisions: u64,

    fn parse(line: []const u8) !Prediction {
        var reader: Reader = .{ .fields = std.mem.tokenizeScalar(u8, line, ' ') };
        const name = reader.fields.next() orelse return error.BadWriterVector;
        const row: Prediction = .{
            .cut = std.meta.stringToEnum(Cut, name) orelse return error.BadWriterVector,
            .amount = try reader.number(),
            .intended = try reader.number(),
            .local_slot = try reader.number(),
            .certified = try reader.number(),
            .live = try reader.answer(),
            .recovered_answer = try reader.answer(),
            .recovered = try reader.balance(),
            .replayed = try reader.flag(),
            .final = try reader.balance(),
            .decisions = try reader.number(),
        };
        if (reader.fields.next() != null or row.amount == 0 or row.amount > seed.maximum)
            return error.BadWriterVector;
        return row;
    }
};

const Boundary = struct {
    step: slots.Step,
    reached: bool = false,

    fn interrupt(context: *anyopaque, step: slots.Step) !void {
        const self: *Boundary = @ptrCast(@alignCast(context));
        if (step != self.step) return;
        self.reached = true;
        return error.InjectedWriterCut;
    }

    fn hook(self: *Boundary) slots.Hook {
        return .{ .context = self, .visit = interrupt };
    }
};

const OracleHost = struct {
    intended: ?slots.Slot = null,
    prior_closed: bool = false,

    fn allow(context: *anyopaque, attempt: AuthorityJournal.Attempt) bool {
        const self: *OracleHost = @ptrCast(@alignCast(context));
        if (attempt.operation == .decide) self.intended = attempt.proposed;
        if (attempt.operation == .acquire and attempt.previous_life != null)
            return self.prior_closed;
        return true;
    }

    fn policy(self: *OracleHost) AuthorityJournal.Policy {
        return .{ .context = self, .allow = allow };
    }
};

fn gatedConfig(witness: *AuthorityJournal.Witness) tx.Config {
    var config = plain;
    config.writer = witness.authority();
    return config;
}

fn verifyAnswer(store: *tx.Store, q: t.Resolve, expected: Answer, bytes: []const u8) !void {
    switch (expected) {
        .unknown => try e.expectError(error.OutcomeUnknown, store.resolve(access, q)),
        .absent, .saved => {
            const found = try store.resolve(access, q);
            defer if (found) |result| result.deinit(a);
            if (expected == .saved) {
                const saved = found orelse return error.MissingPredictedReceipt;
                try e.expectEqual(q.serial, saved.generation);
                try e.expect(saved.replayed);
                try e.expectEqualSlices(u8, bytes, saved.bytes);
            } else try e.expectEqual(null, found);
        },
    }
}

fn verifyBalance(store: *tx.Store, expected: Balance) !void {
    try e.expectEqual(expected.generation, store.directory.slot.generation);
    try expectGrant(store, expected.free, expected.held);
    const child = try store.balance(access, resource, reservation);
    if (expected.held == 0) {
        try e.expectEqual(null, child);
    } else {
        const row = child orelse return error.TestMissingGrant;
        try e.expectEqual(expected.held, row.initial);
        try e.expectEqual(expected.held, row.free);
        try e.expectEqual(1, row.generation);
    }
}

fn decisions(witness: *AuthorityJournal.Witness, intended: slots.Slot) !u64 {
    const end = (try witness.store.describe(witness_access, .{ .scope = witness_scope })).generation;
    var count: u64 = 0;
    for (1..end + 1) |sequence| {
        const entry = try witness.history(sequence);
        if (entry.attempt.operation == .decide) {
            try e.expectEqualDeep(intended, entry.attempt.proposed.?);
            try e.expectEqualDeep(intended, entry.cut);
            count += 1;
        }
    }
    return count;
}

fn comparePrediction(p: Prediction) !void {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.createProtected(a, io, tmp.dir, candidate_leaf, plain, &.{seed});
    try tx.create(a, io, tmp.dir, witness_leaf, witness_config, &.{});
    const origin = try tx.inspectProtected(a, io, tmp.dir, candidate_leaf, plain);

    var host: OracleHost = .{};
    var allocation = reserve[0];
    allocation.quantity = p.amount;
    const payload = "one externally decided reservation";
    var q = request(1, arena.blake3Multihash(payload));
    q.expected = &.{.{ .key = key, .generation = 0 }};
    q.writes = &.{.{ .key = key, .address = q.reply }};
    q.allocations = &.{allocation};
    const resolution = try query(q);
    const bytes = try receipt.encode(a, q, resolution.digest, p.intended);
    defer a.free(bytes);

    {
        var referee = try tx.open(a, io, tmp.dir, witness_leaf, witness_config);
        defer referee.close();
        var witness = try AuthorityJournal.Witness.init(&referee, witness_access, origin.identity, host.policy());
        try witness.enroll();
        var store = try tx.open(a, io, tmp.dir, candidate_leaf, gatedConfig(&witness));
        defer store.close();
        try e.expectEqual(q.reply, try store.stage(access, payload));

        var boundary: Boundary = .{ .step = switch (p.cut) {
            .before_decision, .file_sync => .file_sync,
            .after_decision, .directory_sync => .directory_sync,
            .write => .write,
            .rename => .rename,
            .lost_reply => .directory_sync,
        } };
        switch (p.cut) {
            .before_decision, .after_decision => referee.hook = boundary.hook(),
            .write, .file_sync, .rename, .directory_sync => store.hook = boundary.hook(),
            .lost_reply => {},
        }
        if (p.cut == .lost_reply) {
            const dropped = try store.commit(access, q);
            defer dropped.deinit(a);
            try e.expect(!dropped.replayed);
            try e.expectEqualSlices(u8, bytes, dropped.bytes);
        } else {
            try e.expectError(error.OutcomeUnknown, store.commit(access, q));
            try e.expect(boundary.reached);
        }
        try verifyAnswer(&store, resolution, p.live, bytes);
    }
    host.prior_closed = true;

    const intended = host.intended orelse return error.MissingIntendedSlot;
    try e.expectEqual(p.intended, intended.generation);
    try e.expectEqual(scope, intended.scope);
    try e.expectEqual(plain.epoch, intended.epoch);
    try e.expectEqual(origin.slot.descriptor, intended.previous.?);

    const local = try tx.inspectProtected(a, io, tmp.dir, candidate_leaf, plain);
    try e.expectEqual(p.local_slot, local.slot.generation);
    try e.expectEqualDeep(if (p.local_slot == 0) origin.slot else intended, local.slot);

    var referee = try tx.open(a, io, tmp.dir, witness_leaf, witness_config);
    defer referee.close();
    var witness = try AuthorityJournal.Witness.init(&referee, witness_access, origin.identity, host.policy());
    const authority = witness.authority();
    const certified = try authority.current(authority.context, origin.identity);
    try e.expectEqual(p.certified, certified.generation);
    try e.expectEqualDeep(if (p.certified == 0) origin.slot else intended, certified);
    try e.expectEqual(p.certified, try decisions(&witness, intended));

    var store = try tx.open(a, io, tmp.dir, candidate_leaf, gatedConfig(&witness));
    defer store.close();
    try e.expectEqualDeep(certified, store.directory.slot);
    try verifyAnswer(&store, resolution, p.recovered_answer, bytes);
    try verifyBalance(&store, p.recovered);

    const first = try store.commit(access, q);
    defer first.deinit(a);
    try e.expectEqual(p.replayed, first.replayed);
    try e.expectEqual(p.final.generation, first.generation);
    try e.expectEqualSlices(u8, bytes, first.bytes);
    const again = try store.commit(access, q);
    defer again.deinit(a);
    try e.expect(again.replayed);
    try e.expectEqualSlices(u8, first.bytes, again.bytes);
    try e.expectEqualDeep(intended, store.directory.slot);
    try verifyBalance(&store, p.final);
    try e.expectEqual(p.decisions, try decisions(&witness, intended));
}

test "transaction writer fence compares Bend2 predictions with a reopened durable authority and store" {
    var rows = std.mem.tokenizeScalar(u8, predictions, '\n');
    while (rows.next()) |line| try comparePrediction(try Prediction.parse(line));
}
