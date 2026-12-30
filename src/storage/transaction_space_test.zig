const std = @import("std");
const arena = @import("arena.zig");
const slots = @import("transaction_slots.zig");
const space = @import("transaction_space.zig");
const tx = @import("transaction_commit.zig");
const testing = std.testing;
const t = tx.types;

test "transaction space rounds every object, counts empty files and deduplicates shards" {
    const unit = 4096;
    var plan: space.Estimate = .{};
    var hash = arena.blake3Multihash("");
    try plan.object(unit, hash, 0);
    try testing.expectEqual(space.Cost{ .files = 1, .directories = 1 }, plan.cost);

    hash[3] +%= 1;
    try plan.object(unit, hash, 1);
    hash[3] +%= 1;
    try plan.object(unit, hash, unit);
    try testing.expectEqual(space.Cost{ .allocation_bytes = 8192, .files = 3, .directories = 1 }, plan.cost);

    hash[2] +%= 1;
    try plan.object(unit, hash, unit + 1);
    try testing.expectEqual(space.Cost{ .allocation_bytes = 16384, .files = 4, .directories = 2 }, plan.cost);

    try plan.publication(unit);
    const rounded_slot = std.mem.alignForward(u64, slots.slot_len, unit);
    const expected: space.Cost = .{ .allocation_bytes = 16384 + rounded_slot, .files = 5, .directories = 2 };
    try testing.expectEqual(expected, plan.cost);
    try testing.expectError(error.Overflow, plan.object(unit, hash, std.math.maxInt(u64)));
    try testing.expectEqual(expected, plan.cost);
}

test "transaction space preserves componentwise before and after floors without wrap" {
    const hash = arena.blake3Multihash("descriptor");
    const floors: space.Floors = .{
        .recovery = .{ .allocation_bytes = 4096, .files = 1, .directories = 1 },
        .grant = .{ .allocation_bytes = 4096, .files = 1 },
        .intent = .{ .allocation_bytes = 8192, .files = 5 },
        .part = .{ .allocation_bytes = 4096, .directories = 2 },
        .pin = .{ .directories = 1 },
    };
    const before: space.Debt = .{ .grants = 4, .intents = 0, .unbound_parts = 1, .reader_pins = 0 };
    const after: space.Debt = .{ .grants = 0, .intents = 2, .unbound_parts = 0, .reader_pins = 4 };
    var p: space.Proposal = .{
        .kind = .commit,
        .scope = config.scope,
        .epoch = config.epoch,
        .generation = 1,
        .descriptor = hash,
        .target = arena.blake3Multihash("candidate"),
        .allocation_unit = 4096,
        .writes = .{ .allocation_bytes = 4096, .files = 2, .directories = 1 },
        .before = before,
        .after = after,
    };
    try testing.expectEqual(space.Cost{ .allocation_bytes = 24576, .files = 5, .directories = 3 }, try floors.reserve(before));
    try testing.expectEqual(space.Cost{ .allocation_bytes = 20480, .files = 11, .directories = 5 }, try floors.reserve(after));

    const exact: space.Cost = .{ .allocation_bytes = 28672, .files = 13, .directories = 6 };
    const required = try p.required(floors);
    try testing.expectEqual(exact, required);
    try testing.expect(required.fits(exact));
    try testing.expect(!required.fits(.{ .allocation_bytes = exact.allocation_bytes - 1, .files = exact.files, .directories = exact.directories }));
    try testing.expect(!required.fits(.{ .allocation_bytes = exact.allocation_bytes, .files = exact.files - 1, .directories = exact.directories }));
    try testing.expect(!required.fits(.{ .allocation_bytes = exact.allocation_bytes, .files = exact.files, .directories = exact.directories - 1 }));
    p.before = after;
    p.after = before;
    try testing.expectEqual(exact, try p.required(floors));

    const max = std.math.maxInt(u64);
    p.writes.allocation_bytes = max;
    try testing.expectError(error.Overflow, p.required(floors));
    try testing.expectError(error.Overflow, floors.reserve(.{ .grants = max, .intents = 0, .unbound_parts = 0, .reader_pins = 0 }));
    try testing.expectError(error.Overflow, floors.reserve(.{ .grants = 0, .intents = 0, .unbound_parts = 0, .reader_pins = @as(u128, max) + 1 }));
    try testing.expectError(error.Overflow, (space.Cost{ .files = max }).add(.{ .files = 1 }));
    try testing.expectError(error.Overflow, (space.Cost{ .directories = max }).add(.{ .directories = 1 }));
}

const config: tx.Config = .{
    .scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) },
    .epoch = 1,
    .authority = @splat(4),
    .max_replies = 16,
};
const client: t.Id = @splat(0xa1);
const access: tx.Access = .{ .scope = config.scope, .epoch = config.epoch, .client = client, .authority = config.authority, .read = true, .write = true, .maintain = true };

const Meter = struct {
    allowed: bool = false,
    calls: usize = 0,
    last: ?space.Proposal = null,

    fn provider(self: *Meter) space.Provider {
        return .{ .context = self, .admit = admit };
    }

    fn admit(context: *anyopaque, p: space.Proposal) bool {
        const self: *Meter = @ptrCast(@alignCast(context));
        self.calls += 1;
        self.last = p;
        return self.allowed;
    }

    fn expectLast(self: Meter, kind: space.Proposal.Kind, slot: slots.Slot) !space.Proposal {
        const p = self.last orelse return error.TestExpectedProposal;
        try testing.expectEqual(kind, p.kind);
        try testing.expectEqual(slot.scope, p.scope);
        try testing.expectEqual(slot.epoch, p.epoch);
        try testing.expectEqual(slot.generation, p.generation);
        try testing.expectEqual(slot.descriptor, p.descriptor);
        try testing.expectEqual(4096, p.allocation_unit);
        return p;
    }
};

test "transaction space provisioned genesis can be reopened only with granted space" {
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "space-reopen";
    var meter: Meter = .{};
    var cfg = config;
    cfg.space = meter.provider();
    try tx.create(a, io, tmp.dir, leaf, cfg, &.{});
    try testing.expectEqual(0, meter.calls);
    if (tx.open(a, io, tmp.dir, leaf, cfg)) |opened| {
        var store = opened;
        store.close();
        return error.TestExpectedAdmissionDenial;
    } else |err| try testing.expectEqual(error.NoSpaceLeft, err);
    try testing.expectEqual(1, meter.calls);
    const refused = meter.last orelse return error.TestExpectedProposal;
    try testing.expectEqual(.reopen, refused.kind);
    try testing.expectEqual(0, refused.generation);

    // Refused admission releases the directory lock for an authorized retry.
    meter.allowed = true;
    var store = try tx.open(a, io, tmp.dir, leaf, cfg);
    defer store.close();
    try testing.expectEqual(2, meter.calls);
    const proposal = try meter.expectLast(.reopen, store.directory.slot);
    try testing.expectEqual(refused, proposal);
    try testing.expectEqual(proposal.descriptor, proposal.target);
    try testing.expectEqual(proposal.before, proposal.after);
}

test "transaction space denial precedes staging and publication while exact replies remain available" {
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const leaf = "space-write";
    var meter: Meter = .{ .allowed = true };
    var cfg = config;
    cfg.space = meter.provider();
    try tx.create(a, io, tmp.dir, leaf, cfg, &.{});

    const standalone = "denied standalone stage";
    const staged_hash = arena.blake3Multihash(standalone);
    const inline_reply = "one inline reply";
    const q: t.Commit = .{
        .scope = cfg.scope,
        .client = client,
        .epoch = cfg.epoch,
        .serial = 1,
        .reply = arena.blake3Multihash(inline_reply),
    };
    const wire = try tx.wire.encode(a, .{ .commit = q });
    defer a.free(wire);
    const resolve: t.Resolve = .{ .scope = cfg.scope, .client = client, .serial = q.serial, .digest = tx.wire.digest(wire) };

    const committed = applied: {
        var store = try tx.open(a, io, tmp.dir, leaf, cfg);
        defer store.close();
        const genesis = store.directory.slot;

        meter.allowed = false;
        try testing.expectError(error.NoSpaceLeft, store.stage(access, standalone));
        const stage = try meter.expectLast(.stage, genesis);
        try testing.expectEqual(staged_hash, stage.target);
        try testing.expectEqual(space.Cost{ .allocation_bytes = 4096, .files = 1, .directories = 1 }, stage.writes);
        try testing.expectError(error.NotFound, store.directory.data.verifyLooseBlob(staged_hash));

        try testing.expectError(error.NoSpaceLeft, store.commitWithReply(access, q, inline_reply));
        const decision = try meter.expectLast(.commit, genesis);
        try testing.expect(!std.mem.eql(u8, &decision.target, &genesis.descriptor));
        try testing.expectError(error.NotFound, store.directory.data.verifyLooseBlob(q.reply));
        try testing.expectError(error.NotFound, store.directory.data.verifyLooseBlob(decision.target));
        try testing.expectEqual(genesis, store.directory.slot);
        try testing.expectEqual(null, try store.resolve(access, resolve));

        meter.allowed = true;
        const result = try store.commitWithReply(access, q, inline_reply);
        errdefer result.deinit(a);
        try testing.expect(!result.replayed);
        try testing.expectEqual(1, result.generation);
        try store.directory.data.verifyLooseBlob(q.reply);
        break :applied result;
    };
    defer committed.deinit(a);

    const prior = denied: {
        var store = try tx.open(a, io, tmp.dir, leaf, cfg);
        defer store.close();
        const prior = store.directory.slot;
        try testing.expectEqual(committed.generation, prior.generation);

        meter.allowed = false;
        const calls_before_replay = meter.calls;
        const replay = try store.commitWithReply(access, q, inline_reply);
        defer replay.deinit(a);
        try testing.expect(replay.replayed);
        try testing.expectEqual(committed.generation, replay.generation);
        try testing.expectEqualSlices(u8, committed.bytes, replay.bytes);
        const readback = (try store.resolve(access, resolve)) orelse return error.TestExpectedReply;
        defer readback.deinit(a);
        try testing.expectEqualSlices(u8, committed.bytes, readback.bytes);
        try testing.expectEqual(calls_before_replay, meter.calls);

        try testing.expectError(error.NoSpaceLeft, store.checkpoint(access, .{ .scope = cfg.scope, .generation = prior.generation }));
        _ = try meter.expectLast(.checkpoint, prior);
        try testing.expectEqual(prior, store.directory.slot);
        try testing.expectError(error.NoSpaceLeft, store.retire(access, .{ .scope = cfg.scope, .client = client, .through = q.serial, .expected_floor = 0 }));
        _ = try meter.expectLast(.retire, prior);
        try testing.expectEqual(prior, store.directory.slot);
        try testing.expectEqual(0, (try store.clientWindow(access)).floor);
        try testing.expectEqual(1, (try store.describe(access, .{ .scope = cfg.scope })).live_replies);
        break :denied prior;
    };

    meter.allowed = true;
    var reopened = try tx.open(a, io, tmp.dir, leaf, cfg);
    defer reopened.close();
    try testing.expectEqual(prior, reopened.directory.slot);
    try testing.expectEqual(0, (try reopened.clientWindow(access)).floor);
    const retained = (try reopened.resolve(access, resolve)) orelse return error.TestExpectedReply;
    defer retained.deinit(a);
    try testing.expectEqualSlices(u8, committed.bytes, retained.bytes);
}

// Predictions from spec/bend2/capacity/Vectors.bend. The Bend runner checks
// these TSV rows against the model before Zig runs them against the real types.
const capacity_vectors = [_][]const u8{
    // BEGIN CAPACITY VECTORS
    "reopen\t4096\t0\t0\t0\t0\t0\t0\t0\t0\t0\t4096\t1\t1\t0\t0\t0\t4096\t1\t1\t1",
    "reopen\t4096\t0\t4\t0\t1\t0\t4\t0\t1\t0\t24575\t5\t3\t0\t0\t0\t24576\t5\t3\t0",
    "stage\t4096\t0\t0\t0\t0\t0\t0\t0\t0\t0\t4096\t2\t2\t0\t1\t1\t4096\t2\t2\t1",
    "stage\t4096\t4097\t0\t0\t0\t0\t0\t0\t0\t0\t12288\t3\t2\t8192\t1\t1\t12288\t2\t2\t1",
    "publish\t512\t513\t0\t0\t0\t0\t0\t0\t0\t0\t5632\t3\t2\t1536\t2\t1\t5632\t3\t2\t1",
    "publish\t4096\t1\t4\t0\t1\t0\t0\t2\t0\t4\t32768\t13\t6\t8192\t2\t1\t32768\t13\t6\t1",
    "publish\t4096\t1\t0\t2\t0\t4\t4\t0\t1\t0\t65536\t12\t6\t8192\t2\t1\t32768\t13\t6\t0",
    "publish\t4096\t4096\t4\t0\t1\t0\t0\t2\t0\t4\t65536\t14\t5\t8192\t2\t1\t32768\t13\t6\t0",
    // END CAPACITY VECTORS
};

fn vectorDebt(values: *const [4]u64) space.Debt {
    return .{ .grants = values[0], .intents = values[1], .unbound_parts = values[2], .reader_pins = values[3] };
}

fn vectorCost(values: *const [3]u64) space.Cost {
    return .{ .allocation_bytes = values[0], .files = values[1], .directories = values[2] };
}

test "transaction space Zig matches independent Bend2 capacity vectors" {
    const floors: space.Floors = .{
        .recovery = .{ .allocation_bytes = 4096, .files = 1, .directories = 1 },
        .grant = .{ .allocation_bytes = 4096, .files = 1 },
        .intent = .{ .allocation_bytes = 8192, .files = 5 },
        .part = .{ .allocation_bytes = 4096, .directories = 2 },
        .pin = .{ .directories = 1 },
    };
    const blob = arena.blake3Multihash("payload");
    const prior = arena.blake3Multihash("prior descriptor");
    for (capacity_vectors) |row| {
        var fields = std.mem.splitScalar(u8, row, '\t');
        const name = fields.first();
        const kind: space.Proposal.Kind = if (std.mem.eql(u8, name, "publish"))
            .commit
        else
            std.meta.stringToEnum(space.Proposal.Kind, name) orelse return error.TestInvalidVector;
        var numbers: [20]u64 = undefined;
        for (&numbers) |*n| n.* = try std.fmt.parseInt(u64, fields.next() orelse return error.TestInvalidVector, 10);
        try testing.expectEqual(null, fields.next());

        const unit = numbers[0];
        var estimate: space.Estimate = .{};
        switch (kind) {
            .reopen => {},
            .stage, .commit => {
                try estimate.object(unit, blob, numbers[1]);
                if (kind == .commit) try estimate.publication(unit);
            },
            else => return error.TestInvalidVector,
        }
        try testing.expectEqual(vectorCost(numbers[13..16]), estimate.cost);

        const proposal: space.Proposal = .{
            .kind = kind,
            .scope = config.scope,
            .epoch = config.epoch,
            .generation = 1,
            .descriptor = prior,
            .target = switch (kind) {
                .reopen => prior,
                .stage => blob,
                .commit => arena.blake3Multihash("candidate descriptor"),
                else => unreachable,
            },
            .allocation_unit = unit,
            .writes = estimate.cost,
            .before = vectorDebt(numbers[2..6]),
            .after = vectorDebt(numbers[6..10]),
        };
        const required = try proposal.required(floors);
        try testing.expectEqual(vectorCost(numbers[16..19]), required);
        try testing.expect(numbers[19] <= 1);
        try testing.expectEqual(numbers[19] == 1, required.fits(vectorCost(numbers[10..13])));
    }
}

test "transaction space pure staging checks precede one combined quota decision" {
    const Gate = struct {
        attempts: usize = 0,
        charged: u64 = 0,
        fn check(_: *anyopaque, who: t.Id, _: t.Request) bool {
            return std.meta.eql(who, client);
        }
        fn legacy(_: *anyopaque, _: t.Id, _: usize) bool {
            unreachable;
        }
        fn authorize(_: *anyopaque, who: t.Id, n: usize) bool {
            return std.meta.eql(who, client) and n <= 6;
        }
        fn charge(ctx: *anyopaque, p: space.Proposal) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (p.staging) |stage| {
                self.attempts += 1;
                if (!std.meta.eql(stage.client, client) or stage.bytes > 5) return false;
                self.charged += stage.bytes;
            }
            return true;
        }
    };
    var gate: Gate = .{};
    var cfg = config;
    cfg.space = .{ .context = &gate, .admit = Gate.charge };
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "stage", cfg, &.{});
    var store = try tx.open(a, io, tmp.dir, "stage", cfg);
    defer store.close();
    var restricted = access;
    restricted.policy = .{ .context = &gate, .allow = Gate.check, .allow_stage = Gate.legacy };
    try testing.expectError(error.AccessDenied, store.stage(restricted, "abc"));
    restricted.policy.?.check_stage = Gate.authorize;
    try testing.expectError(error.AccessDenied, store.stage(restricted, "refused"));
    var q: t.Commit = .{ .scope = cfg.scope, .epoch = cfg.epoch, .client = client, .serial = 1, .reply = arena.blake3Multihash("reply") };
    q.expected = &.{.{ .key = "absent", .generation = 3 }};
    try testing.expectError(error.CompareFailed, store.commitWithReply(restricted, q, "reply"));
    try testing.expectEqual(0, gate.attempts);
    try testing.expectError(error.NoSpaceLeft, store.stage(restricted, "denied"));
    try testing.expectEqual(0, gate.charged);
    _ = try store.stage(restricted, "abc");
    q.expected = &.{};
    (try store.commitWithReply(restricted, q, "reply")).deinit(a);
    (try store.commitWithReply(restricted, q, "reply")).deinit(a);
    try testing.expectEqual(3, gate.attempts);
    try testing.expectEqual(8, gate.charged);
}
