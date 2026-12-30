//! PAIR.md section 2. Simulate host time and delivery while all admissions,
//! evidence facts, head updates and CPU charges use a real transaction store.
const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const arena = @import("storage/arena.zig");
const t = tx.types;
const g = t.grants;
const testing = std.testing;
const a = testing.allocator;
const io = testing.io;

const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 512 };
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = @splat(5), .authority = config.authority, .read = true, .write = true, .maintain = true };
const cpu: g.ResourceKey = .{ .account_id = @splat(6), .unit_id = @splat(7) };
const cpu_root: t.Id = @splat(8);
const cpu_units = 120 * 2; // The unit is half a CPU-second.
const stream = "offline-evidence";
const head_key = "offline-evidence-head";
const leaf = "store";
const ordinary_slots = 384;
const max_admissions = ordinary_slots / 3;
const reconnect_tick = 300;
const work_ticks = 20;
const safety_ticks = 20;
const credit_per_tick = 20;
const digest_hex = "c09d5e4698e3e78cff17a404a30fcaab97f700a179b3321a3df3ac07bcc98d32";

const Phase = enum(u16) { admission, action, exit };
const Label = struct {
    job: u16,
    phase: Phase,
    tick: u16,

    fn encode(self: Label, buffer: []u8) ![]u8 {
        return std.fmt.bufPrint(buffer, "{{\"id\":{d},\"phase\":{d},\"tick\":{d}}}\n", .{ self.job, @intFromEnum(self.phase), self.tick });
    }

    fn allocation(self: Label, parent_generation: u64) g.Allocation {
        var id: t.Id = @splat(0);
        std.mem.writeInt(u16, id[0..2], self.job, .little);
        return .{
            .scope = scope,
            .resource = cpu,
            .reservation_id = id,
            .parent_reservation_id = cpu_root,
            .previous_generation = if (self.phase == .admission) parent_generation else 1,
            .operation = if (self.phase == .admission) .reserve else .spend,
            .quantity = 1,
        };
    }
};

const FirstHold = struct { arrival: u16, tick: u16, recorded: u16, outstanding: u16 };
const Tape = struct {
    starts: [max_admissions]u16 = @splat(0),
    admitted: u16 = 0,
    exited: u16 = 0,
    recorded: u16 = 0,
    outstanding: u16 = 0,
    generation: u64 = 0,
    cpu_generation: u64 = 1,
    last_exit: ?u16 = null,
    first_hold: ?FirstHold = null,
    head: ?t.Hash = null,

    fn add(self: *Tape, labels: *std.ArrayList(Label), label: Label) void {
        labels.appendAssumeCapacity(label);
        self.outstanding -= 1;
        self.recorded += 1;
    }

    /// The work and evidence reservations are simulated host policy. The
    /// host applies a nonempty tick only after its single atomic Commit.
    fn tick(self: *Tape, store: *tx.Store, time: u16, reply: t.Hash) !void {
        var next = self.*;
        var label_storage: [3]Label = undefined;
        var labels = std.ArrayList(Label).initBuffer(&label_storage);
        for (self.starts[0..self.admitted], 1..) |start, index| {
            const job: u16 = @intCast(index);
            if (start + 1 == time) next.add(&labels, .{ .job = job, .phase = .action, .tick = time });
            if (start + work_ticks == time) {
                next.add(&labels, .{ .job = job, .phase = .exit, .tick = time });
                next.exited += 1;
                next.last_exit = time;
            }
        }

        if (time < reconnect_tick) {
            const evidence_available = next.recorded + next.outstanding + 3 <= ordinary_slots;
            const cpu_available = next.admitted < cpu_units;
            const before_deadline = time + work_ticks + safety_ticks <= reconnect_tick;
            if (evidence_available and cpu_available and before_deadline) {
                next.starts[next.admitted] = time;
                next.admitted += 1;
                next.outstanding += 3;
                next.add(&labels, .{ .job = next.admitted, .phase = .admission, .tick = time });
            } else if (next.first_hold == null) {
                next.first_hold = .{ .arrival = time + 1, .tick = time, .recorded = next.recorded, .outstanding = next.outstanding };
            }
        }

        try testing.expect(next.recorded + next.outstanding <= ordinary_slots);
        try testing.expectEqual(3 * next.admitted, next.recorded + next.outstanding);
        if (labels.items.len != 0) {
            var facts: [3]t.Fact = undefined;
            var alloc_storage: [2]g.Allocation = undefined;
            var allocs = std.ArrayList(g.Allocation).initBuffer(&alloc_storage);
            for (labels.items, 0..) |label, index| {
                var bytes: [64]u8 = undefined;
                const line = try label.encode(&bytes);
                const hash = try store.stage(access, line);
                facts[index] = .{
                    .stream = stream,
                    .sequence = @as(u64, self.recorded) + index + 1,
                    .kind = @intFromEnum(label.phase) + 1,
                    .schema = 1,
                    .payload = hash,
                };
                if (label.phase != .action) {
                    allocs.appendAssumeCapacity(label.allocation(next.cpu_generation));
                    next.cpu_generation += 1;
                }
                next.head = hash;
            }
            const result = try store.commit(access, .{
                .scope = scope,
                .epoch = config.epoch,
                .client = access.client,
                .serial = self.generation + 1,
                .expected = &.{.{ .key = head_key, .generation = self.generation, .address = self.head }},
                .writes = &.{.{ .key = head_key, .address = next.head }},
                .facts = facts[0..labels.items.len],
                .allocations = allocs.items,
                .reply = reply,
            });
            defer result.deinit(a);
            try testing.expect(!result.replayed);
            try testing.expectEqual(self.generation + 1, result.generation);
            next.generation = result.generation;
            try testing.expectEqual(@as(u64, next.recorded), (try store.frontier(access, stream)).sequence);
            try next.expectCpu(store);
        }
        self.* = next;
    }

    fn expectCpu(self: Tape, store: *tx.Store) !void {
        const grant = (try store.balance(access, cpu, cpu_root)) orelse return error.MissingCpuGrant;
        try testing.expectEqual(@as(u64, cpu_units) - self.admitted, grant.free);
        try testing.expectEqual(@as(u64, self.admitted) - self.exited, grant.direct);
        try testing.expectEqual(@as(u64, self.exited), grant.spent);
        try testing.expectEqual(self.cpu_generation, grant.generation);
    }
};

const Delivery = enum { accepted, duplicate };

const Receiver = struct {
    acked: u64 = 0,
    previous: ?t.Hash = null,
    accepted: [ordinary_slots]t.Hash = undefined,
    digest: std.crypto.hash.sha2.Sha256 = .init(.{}),

    fn deliver(self: *Receiver, store: *tx.Store, sequence: u64) !Delivery {
        if (sequence > self.acked + 1) return error.DeliveryGap;
        const fact = (try store.fact(access, stream, sequence)) orelse return error.MissingEvidence;
        try testing.expectEqual(sequence, fact.sequence);
        try testing.expectEqual(1, fact.schema);
        const line = try store.factPayload(access, stream, sequence, 64);
        defer a.free(line);
        try testing.expectEqual(fact.payload, arena.blake3Multihash(line));
        const phase_key = "\"phase\":";
        const phase_offset = (std.mem.indexOf(u8, line, phase_key) orelse return error.MissingEvidencePhase) + phase_key.len;
        if (phase_offset >= line.len or line[phase_offset] < '0' or line[phase_offset] > '2') return error.InvalidEvidencePhase;
        try testing.expectEqual(@as(u16, line[phase_offset] - '0') + 1, fact.kind);
        if (sequence <= self.acked) {
            try testing.expectEqual(self.accepted[sequence - 1], fact.hash);
            return .duplicate;
        }
        try testing.expectEqual(self.previous, fact.previous);
        if (sequence == 1) try testing.expectEqualStrings("{\"id\":1,\"phase\":0,\"tick\":0}\n", line);
        if (sequence == ordinary_slots) try testing.expectEqualStrings("{\"id\":128,\"phase\":2,\"tick\":147}\n", line);
        self.digest.update(line);
        self.previous = fact.hash;
        self.accepted[sequence - 1] = fact.hash;
        self.acked = sequence;
        return .accepted;
    }

    fn verify(self: *Receiver, store: *tx.Store) !void {
        try testing.expectEqual(ordinary_slots, self.acked);
        try testing.expectEqual(self.previous, (try store.frontier(access, stream)).hash);
        try testing.expectEqualStrings(digest_hex, &std.fmt.bytesToHex(self.digest.finalResult(), .lower));
    }
};

fn replayWithGap(store: *tx.Store) !void {
    var receiver: Receiver = .{};
    for (1..ordinary_slots + 1) |sequence| {
        if (sequence == 113) continue;
        if (sequence == 114) {
            try testing.expectError(error.DeliveryGap, receiver.deliver(store, sequence));
            try testing.expectEqual(112, receiver.acked);
            try testing.expectEqual(Delivery.accepted, try receiver.deliver(store, receiver.acked + 1));
        }
        try testing.expectEqual(Delivery.accepted, try receiver.deliver(store, sequence));
        if (sequence == 31) {
            try testing.expectEqual(Delivery.duplicate, try receiver.deliver(store, sequence));
            try testing.expectEqual(31, receiver.acked);
        }
    }
    try receiver.verify(store);
}

fn replayWithCredit(store: *tx.Store) !void {
    var receiver: Receiver = .{};
    var ack_tick: ?u16 = null;
    // Feed reconnection is at tick 300. Credit is available at the end of
    // each following tick, beginning at 301. There are no new arrivals.
    for (reconnect_tick + 1..321) |tick| {
        const until = @min(receiver.acked + credit_per_tick, ordinary_slots);
        while (receiver.acked < until) {
            try testing.expectEqual(Delivery.accepted, try receiver.deliver(store, receiver.acked + 1));
        }
        if (receiver.acked == ordinary_slots) {
            ack_tick = @intCast(tick);
            break;
        }
    }
    try testing.expectEqual(@as(?u16, 320), ack_tick);
    try receiver.verify(store);
}

test "transaction offline records the 30-second interruption and replays all 384 facts" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{.{ .resource = cpu, .id = cpu_root, .maximum = cpu_units }});

    var tape: Tape = .{};
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        const reply = try store.stage(access, "offline evidence tick accepted");
        for (0..reconnect_tick) |tick| try tape.tick(&store, @intCast(tick), reply);
    }
    try testing.expectEqual(@as(?FirstHold, .{ .arrival = 129, .tick = 128, .recorded = 365, .outstanding = 19 }), tape.first_hold);
    try testing.expectEqual(128, tape.admitted);
    try testing.expectEqual(128, tape.exited);
    try testing.expectEqual(0, tape.outstanding);
    try testing.expectEqual(@as(?u16, 147), tape.last_exit);
    try testing.expectEqual(ordinary_slots, tape.recorded);
    try testing.expectEqual(148, tape.generation);

    var reopened = try tx.open(a, io, tmp.dir, leaf, config);
    defer reopened.close();
    try tape.expectCpu(&reopened);
    const description = try reopened.describe(access, .{ .scope = scope });
    try testing.expectEqual(tape.generation, description.generation);
    try testing.expectEqual(ordinary_slots, (try reopened.frontier(access, stream)).sequence);
    const final_fact = (try reopened.fact(access, stream, ordinary_slots)) orelse return error.MissingEvidence;
    try testing.expectEqual(tape.head, final_fact.payload);
    const page = try reopened.readAt(access, .{ .scope = scope, .generation = tape.generation, .keys = &.{head_key}, .credit = 512 });
    defer page.deinit(a);
    try testing.expectEqual(1, page.entries.len);
    try testing.expectEqual(tape.generation, page.entries[0].value.generation);
    try testing.expectEqual(tape.head, page.entries[0].value.address);
    try replayWithGap(&reopened);
    try replayWithCredit(&reopened);
    try testing.expectEqual(null, try reopened.fact(access, stream, ordinary_slots + 1));
}

// Host-policy fixture only. Rural records and verifies durability. The
// supervisor decides these effects locally and this test invokes none.
const Effect = enum {
    read,
    compile_and_test,
    private_revision,
    local_inference,
    paid_inference,
    publish,
    reassign,
    message,
    delete_last_replica,
    unknown,
};
const Verdict = enum { allow, require_spending_reservation, hold, refuse };
const Effects = std.EnumSet(Effect);

const Grant = struct {
    scope: t.Scope = scope,
    epoch: u64 = config.epoch,
    ends: u16 = reconnect_tick,
    cpu_budget: u64 = 20,
    spending_ceiling: u64 = 100,
    effects: Effects = .initFull(),

    fn narrow(self: Grant, child: Grant) !Grant {
        if (!self.scope.eql(child.scope) or self.epoch != child.epoch or child.ends > self.ends or
            child.cpu_budget > self.cpu_budget or child.spending_ceiling > self.spending_ceiling or
            !child.effects.subsetOf(self.effects)) return error.WidenedGrant;
        return child;
    }
};

const Check = struct {
    scope: t.Scope = scope,
    epoch: u64 = config.epoch,
    now: u16,
    cpu_required: u64 = 1,
    evidence_available: u16 = 1,
    trusted_time: bool = true,
    verified_inputs: bool = true,
    provider_authorized: bool = true,
    max_charge: u64 = 0,
    spending_reserved: u64 = 0,
};

fn offlineVerdict(grant: Grant, effect: Effect, check: Check) Verdict {
    if (!grant.scope.eql(check.scope) or grant.epoch != check.epoch or
        !check.trusted_time or !check.verified_inputs or check.now >= grant.ends or
        check.cpu_required > grant.cpu_budget or check.evidence_available == 0 or
        !grant.effects.contains(effect)) return .refuse;
    return switch (effect) {
        .read, .compile_and_test, .private_revision, .local_inference => .allow,
        .paid_inference => if (!check.provider_authorized or check.max_charge > grant.spending_ceiling)
            .refuse
        else if (check.spending_reserved < check.max_charge)
            .require_spending_reservation
        else
            .allow,
        .publish, .reassign, .message => .hold,
        .delete_last_replica, .unknown => .refuse,
    };
}

test "transaction offline policy table applies to new, running and delegated children" {
    const parent: Grant = .{};
    var run = parent;
    run.ends = 260;
    run.cpu_budget = 10;
    run.spending_ceiling = 80;
    const running = try parent.narrow(run);
    var delegated = running;
    delegated.ends = 200;
    delegated.cpu_budget = 4;
    const grandchild = try running.narrow(delegated);

    const levels = [_]struct { grant: Grant, at: u16 }{
        .{ .grant = parent, .at = 0 }, // New child.
        .{ .grant = running, .at = 80 }, // Already running.
        .{ .grant = grandchild, .at = 150 }, // Delegated grandchild.
    };
    const table = [_]struct { effect: Effect, result: Verdict }{
        .{ .effect = .read, .result = .allow },
        .{ .effect = .compile_and_test, .result = .allow },
        .{ .effect = .private_revision, .result = .allow },
        .{ .effect = .local_inference, .result = .allow },
        .{ .effect = .paid_inference, .result = .require_spending_reservation },
        .{ .effect = .publish, .result = .hold },
        .{ .effect = .reassign, .result = .hold },
        .{ .effect = .message, .result = .hold },
        .{ .effect = .delete_last_replica, .result = .refuse },
    };
    for (levels) |child| {
        for (table) |row| {
            try testing.expectEqual(row.result, offlineVerdict(child.grant, row.effect, .{ .now = child.at, .max_charge = 80 }));
        }
        try testing.expectEqual(Verdict.allow, offlineVerdict(child.grant, .paid_inference, .{ .now = child.at, .max_charge = 80, .spending_reserved = 80 }));
        try testing.expectEqual(Verdict.refuse, offlineVerdict(child.grant, .paid_inference, .{
            .now = child.at,
            .max_charge = 80,
            .spending_reserved = 80,
            .provider_authorized = false,
        }));
        try testing.expectEqual(Verdict.refuse, offlineVerdict(child.grant, .unknown, .{ .now = child.at }));
        try testing.expectEqual(Verdict.refuse, offlineVerdict(child.grant, .read, .{ .now = child.grant.ends }));
        try testing.expectEqual(Verdict.refuse, offlineVerdict(child.grant, .read, .{ .now = child.at, .evidence_available = 0 }));
        try testing.expectEqual(Verdict.refuse, offlineVerdict(child.grant, .compile_and_test, .{ .now = child.at, .verified_inputs = false }));
        try testing.expectEqual(Verdict.refuse, offlineVerdict(child.grant, .read, .{ .now = child.at, .trusted_time = false }));
        try testing.expectEqual(Verdict.refuse, offlineVerdict(child.grant, .read, .{ .now = child.at, .epoch = config.epoch + 1 }));
        try testing.expectEqual(Verdict.refuse, offlineVerdict(child.grant, .local_inference, .{ .now = child.at, .cpu_required = child.grant.cpu_budget + 1 }));
    }

    var narrowed = grandchild;
    narrowed.effects.remove(.paid_inference);
    const local_only = try grandchild.narrow(narrowed);
    try testing.expectEqual(Verdict.refuse, offlineVerdict(local_only, .paid_inference, .{ .now = 150, .max_charge = 80, .spending_reserved = 80 }));
    try testing.expectError(error.WidenedGrant, local_only.narrow(grandchild));
    var other = local_only;
    other.scope.tenant_id[0] ^= 1;
    try testing.expectError(error.WidenedGrant, local_only.narrow(other));
    try testing.expectEqual(Verdict.refuse, offlineVerdict(local_only, .read, .{ .now = 150, .scope = other.scope }));
    other = local_only;
    other.epoch += 1;
    try testing.expectError(error.WidenedGrant, local_only.narrow(other));
    other = local_only;
    other.ends += 1;
    try testing.expectError(error.WidenedGrant, local_only.narrow(other));
    other = local_only;
    other.cpu_budget += 1;
    try testing.expectError(error.WidenedGrant, local_only.narrow(other));
    other = local_only;
    other.spending_ceiling += 1;
    try testing.expectError(error.WidenedGrant, local_only.narrow(other));
}
