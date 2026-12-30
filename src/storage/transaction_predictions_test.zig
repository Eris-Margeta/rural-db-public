//! Replay the independent Bend2 model's process-cut and retirement predictions.
const std = @import("std");
const tx = @import("transaction_commit.zig");
const t = tx.types;
const g = t.grants;
const outcome = @import("transaction_outcome.zig");
const slots = @import("transaction_slots.zig");

const testing = std.testing;
const a = testing.allocator;
const io = testing.io;
const leaf = "predicted-domain";
const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 16 };
const client: t.Id = @splat(5);
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = client, .authority = config.authority, .read = true, .write = true, .maintain = true };
const resource: g.ResourceKey = .{ .account_id = @splat(6), .unit_id = @splat(7) };
const root_id: t.Id = @splat(8);
const child_id: t.Id = @splat(9);

const predictions =
    // BEGIN VECTORS
    \\write 80 27 2 0 0 100 0 0 1 73 3 4
    \\file_sync 80 27 2 0 0 100 0 0 1 73 3 4
    \\rename 80 27 2 1 1 20 80 1 1 73 3 4
    \\directory_sync 80 27 2 1 1 20 80 1 1 73 3 4
    \\lost_reply 80 27 1 1 1 20 80 1 1 73 3 4
    \\write 1 0 2 0 0 100 0 0 1 100 3 4
    \\rename 1 1 2 1 1 99 1 1 0 99 2 3
    \\lost_reply 100 100 1 1 1 0 100 1 0 0 2 3
    // END VECTORS
;

const Answer = enum(u64) { absent, saved, unknown, retired };
const Tokens = std.mem.TokenIterator(u8, .scalar);

fn number(fields: *Tokens) !u64 {
    return std.fmt.parseInt(u64, fields.next() orelse return error.BadVector, 10);
}

fn flag(fields: *Tokens) !bool {
    return switch (try number(fields)) {
        0 => false,
        1 => true,
        else => error.BadVector,
    };
}

const Prediction = struct {
    step: ?slots.Step,
    hold: u64,
    cost: u64,
    live: Answer,
    recovered: Answer,
    recovered_generation: u64,
    recovered_free: u64,
    recovered_hold: u64,
    replayed: bool,
    pending: bool,
    final_free: u64,
    floor: u64,
    final_generation: u64,

    fn parse(line: []const u8) !Prediction {
        var fields = std.mem.tokenizeScalar(u8, line, ' ');
        const cut = fields.next() orelse return error.BadVector;
        const row: Prediction = .{
            .step = if (std.mem.eql(u8, cut, "lost_reply")) null else std.meta.stringToEnum(slots.Step, cut) orelse return error.BadVector,
            .hold = try number(&fields),
            .cost = try number(&fields),
            .live = std.enums.fromInt(Answer, try number(&fields)) orelse return error.BadVector,
            .recovered = std.enums.fromInt(Answer, try number(&fields)) orelse return error.BadVector,
            .recovered_generation = try number(&fields),
            .recovered_free = try number(&fields),
            .recovered_hold = try number(&fields),
            .replayed = try flag(&fields),
            .pending = try flag(&fields),
            .final_free = try number(&fields),
            .floor = try number(&fields),
            .final_generation = try number(&fields),
        };
        if (fields.next() != null or row.hold == 0 or row.hold > 100 or row.cost > row.hold)
            return error.BadVector;
        return row;
    }
};

const Fault = struct {
    target: slots.Step,
    reached: bool = false,

    fn inject(context: *anyopaque, step: slots.Step) !void {
        const self: *Fault = @ptrCast(@alignCast(context));
        if (step == self.target) {
            self.reached = true;
            return error.PredictionFault;
        }
    }
};

fn allocation(op: g.Operation, generation: u64, quantity: u64) g.Allocation {
    return .{
        .scope = scope,
        .resource = resource,
        .reservation_id = child_id,
        .parent_reservation_id = root_id,
        .previous_generation = generation,
        .operation = op,
        .quantity = quantity,
    };
}

fn commit(serial: u64, reply: t.Hash, ops: []const g.Allocation) t.Commit {
    return .{ .scope = scope, .client = client, .serial = serial, .epoch = config.epoch, .allocations = ops, .reply = reply };
}

fn query(q: t.Commit) !t.Resolve {
    const raw = try tx.wire.encode(a, .{ .commit = q });
    defer a.free(raw);
    return .{ .scope = scope, .client = client, .serial = q.serial, .digest = tx.wire.digest(raw) };
}

fn retire(through: u64) t.Retire {
    return .{ .scope = scope, .client = client, .through = through, .expected_floor = 0 };
}

fn expectAnswer(store: *tx.Store, q: t.Resolve, expected: Answer, receipt: []const u8) !void {
    switch (expected) {
        .unknown => try testing.expectError(error.OutcomeUnknown, store.resolve(access, q)),
        .retired => try testing.expectError(error.Retired, store.resolve(access, q)),
        .absent, .saved => {
            const result = try store.resolve(access, q);
            defer if (result) |reply| reply.deinit(a);
            if (expected == .saved) {
                const reply = result orelse return error.MissingPredictedReply;
                try testing.expectEqual(q.serial, reply.generation);
                try testing.expect(reply.replayed);
                try testing.expectEqualSlices(u8, receipt, reply.bytes);
            } else {
                try testing.expectEqual(null, result);
            }
        },
    }
}

fn expectBalance(store: *tx.Store, free: u64, held: u64, cost: u64) !void {
    const root = try store.balance(access, resource, root_id) orelse return error.MissingPredictedGrant;
    try testing.expectEqual(free, root.free);
    try testing.expectEqual(held, root.direct);
    try testing.expectEqual(cost, root.spent);
    try testing.expectEqual(100, root.free + root.direct + root.spent);
}

fn expectTerminal(store: *tx.Store, prediction: Prediction) !void {
    const description = try store.describe(access, .{ .scope = scope });
    try testing.expectEqual(prediction.final_generation, description.generation);
    try testing.expectEqual(0, description.live_replies);
    try expectBalance(store, prediction.final_free, 0, prediction.cost);
    const child = try store.balance(access, resource, child_id) orelse return error.MissingPredictedGrant;
    const terminal: g.Status = if (prediction.pending) .returned else .closed;
    try testing.expectEqual(terminal, child.status);
}

fn replay(row: Prediction) !void {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, leaf, config, &.{.{ .resource = resource, .id = root_id, .maximum = 100 }});
    var reply: t.Hash = undefined;
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        reply = try store.stage(access, "predicted application reply");
        const ops = [_]g.Allocation{allocation(.reserve, 1, row.hold)};
        const reserve = commit(1, reply, &ops);
        const resolve = try query(reserve);
        const receipt = try outcome.encode(a, reserve, resolve.digest, 1);
        defer a.free(receipt);
        if (row.step) |step| {
            var fault: Fault = .{ .target = step };
            store.hook = .{ .context = &fault, .visit = Fault.inject };
            try testing.expectError(error.OutcomeUnknown, store.commit(access, reserve));
            try testing.expect(fault.reached);
            store.hook = null;
        } else {
            // The caller loses the successful transport reply in this row.
            const lost = try store.commit(access, reserve);
            lost.deinit(a);
        }
        try expectAnswer(&store, resolve, row.live, receipt);
    }

    const reserve_ops = [_]g.Allocation{allocation(.reserve, 1, row.hold)};
    const spend_ops = [_]g.Allocation{allocation(.spend, 1, row.cost)};
    const release_ops = [_]g.Allocation{allocation(.return_unused, 2, row.hold - row.cost)};
    const reserve = commit(1, reply, &reserve_ops);
    const spend = commit(2, reply, &spend_ops);
    const release = commit(3, reply, &release_ops);
    const reserve_query = try query(reserve);
    const spend_query = try query(spend);
    const receipt = try outcome.encode(a, reserve, reserve_query.digest, 1);
    defer a.free(receipt);
    {
        var store = try tx.open(a, io, tmp.dir, leaf, config);
        defer store.close();
        try testing.expectEqual(row.recovered_generation, (try store.describe(access, .{ .scope = scope })).generation);
        try expectBalance(&store, row.recovered_free, row.recovered_hold, 0);
        try expectAnswer(&store, reserve_query, row.recovered, receipt);

        const retried = try store.commit(access, reserve);
        defer retried.deinit(a);
        try testing.expectEqual(row.replayed, retried.replayed);
        try testing.expectEqual(1, retried.generation);
        try testing.expectEqualSlices(u8, receipt, retried.bytes);
        try expectBalance(&store, 100 - row.hold, row.hold, 0);
        try testing.expectError(error.Pending, store.retire(access, retire(1)));

        const settled = try store.commit(access, spend);
        defer settled.deinit(a);
        try testing.expectEqual(2, settled.generation);
        try expectBalance(&store, 100 - row.hold, row.hold - row.cost, row.cost);
        const duplicate = try store.commit(access, reserve);
        defer duplicate.deinit(a);
        try testing.expect(duplicate.replayed);
        try testing.expectEqual(1, duplicate.generation);
        try testing.expectEqualSlices(u8, retried.bytes, duplicate.bytes);

        if (row.pending) {
            try testing.expectError(error.Pending, store.retire(access, retire(2)));
            const returned = try store.commit(access, release);
            defer returned.deinit(a);
            try testing.expectEqual(3, returned.generation);
        }

        try testing.expectEqual(row.final_generation, try store.retire(access, retire(row.floor)));
        try expectTerminal(&store, row);
    }

    var reopened = try tx.open(a, io, tmp.dir, leaf, config);
    defer reopened.close();
    try expectTerminal(&reopened, row);
    try expectAnswer(&reopened, reserve_query, .retired, receipt);
    try expectAnswer(&reopened, spend_query, .retired, &.{});
    if (row.pending) try expectAnswer(&reopened, try query(release), .retired, &.{});
    try testing.expectError(error.Retired, reopened.commit(access, reserve));
}

test "transaction predictions replay every Bend2 publication and retirement row" {
    var lines = std.mem.tokenizeScalar(u8, predictions, '\n');
    var count: usize = 0;
    while (lines.next()) |line| {
        errdefer std.debug.print("failing Bend2 transaction prediction: {s}\n", .{line});
        try replay(try Prediction.parse(line));
        count += 1;
    }
    try testing.expectEqual(8, count);
}
