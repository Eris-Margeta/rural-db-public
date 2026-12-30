const std = @import("std");
const tests = @import("pipe_counters_test.zig");
const tx = @import("storage/transaction_commit.zig");
const Meter = @import("service/pipe_meter.zig").Meter;
const wire = @import("transport/pipe_flights.zig");
const e = std.testing;
const a = e.allocator;
const io = e.io;

const local = [_]u8{6} ** 32;
const declaration = [_]u8{8} ** 32;
const meter_key = "\x00rural/pipe-meter/1/".* ++ local ++ declaration;

fn meter(store: *tx.Store, limit: u64, block: u64) Meter {
    return .{ .store = store, .access = tests.access, .local = local, .declaration = declaration, .limit = limit, .block = block };
}

test "peer pipe meter preflights handshake bytes without committing or consuming a reservation" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var witness: tests.Witness = .{};
    const config = witness.config();
    try tx.create(a, io, tmp.dir, "meter", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "meter", config);
    defer store.close();
    var first = meter(&store, wire.hello_len + 100, wire.hello_len);

    const genesis = witness.cut;
    try first.checkAvailable(wire.hello_len);
    try e.expectError(error.WireBudgetExceeded, first.checkAvailable(wire.hello_len + 101));
    try e.expectEqual(@as(u64, 0), try first.reserved());
    try e.expectEqualDeep(genesis, witness.cut);

    try first.spend(wire.hello_len - 100);
    const charged = witness.cut;
    try first.checkAvailable(wire.cookie_len);
    try first.checkAvailable(200); // Half is cached, half is still unreserved.
    try e.expectError(error.WireBudgetExceeded, first.checkAvailable(201));
    try e.expectEqual(@as(u64, wire.hello_len), try first.reserved());
    try e.expectEqualDeep(charged, witness.cut);
    try first.spend(200);
    try e.expectError(error.WireBudgetExceeded, first.checkAvailable(1));

    witness.owner = null;
    try e.expectError(error.WriterFenced, first.checkAvailable(0));
}

test "peer pipe meter caches committed reservations, bounds refills, and forfeits across writer lives" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var witness: tests.Witness = .{};
    const config = witness.config();
    try tx.create(a, io, tmp.dir, "meter", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "meter", config);
    var first = meter(&store, 100, 32);
    {
        defer store.close();
        try e.expectEqual(@as(u64, 0), try first.reserved());
        try first.spend(10);
        try e.expectEqual(@as(u64, 32), try first.reserved());
        const cut = witness.cut;
        try first.spend(10);
        try first.spend(0);
        try e.expectEqualDeep(cut, witness.cut);

        // Only 12 cached bytes remain. The 48-byte shortage is larger than a block.
        try first.spend(60);
        try e.expectEqual(@as(u64, 80), try first.reserved());
        try e.expectError(error.WireBudgetExceeded, first.spend(21));
        // Reserve the smaller 20-byte remainder, consume 16 and leave four unused.
        try first.spend(16);
        try e.expectEqual(@as(u64, 100), try first.reserved());
        try e.expectError(error.WireBudgetExceeded, first.spend(5));
    }
    store = try tx.open(a, io, tmp.dir, "meter", config);
    defer store.close();
    try e.expectError(error.InvalidMeter, first.spend(1));
    var reopened = meter(&store, 100, 32);
    try e.expectEqual(@as(u64, 100), try reopened.reserved());
    try e.expectError(error.WireBudgetExceeded, reopened.spend(1));

    var wrong_limit = meter(&store, 101, 32);
    try e.expectError(error.WireBudgetChanged, wrong_limit.reserved());
    try e.expectError(error.WireBudgetChanged, wrong_limit.spend(1));
    try e.expectError(error.WireBudgetChanged, wrong_limit.spend(0));

    var other_declaration = meter(&store, 1, 32);
    other_declaration.declaration[0] += 1;
    try other_declaration.spend(1);
    try e.expectEqual(@as(u64, 1), try other_declaration.reserved());
    var other_local = meter(&store, 2, 32);
    other_local.local[0] += 1;
    try other_local.spend(2);
    try e.expectEqual(@as(u64, 2), try other_local.reserved());
}

test "peer pipe meter rejects copied and retargeted caches and rechecks the writer fence" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var witness: tests.Witness = .{};
    const config = witness.config();
    try tx.create(a, io, tmp.dir, "meter", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "meter", config);
    defer store.close();
    var original = meter(&store, 100, 32);
    try original.spend(1);
    var copy = original;
    try e.expectError(error.InvalidMeter, copy.spend(1));
    try e.expectError(error.InvalidMeter, copy.reserved());

    original.limit += 1;
    try e.expectError(error.InvalidMeter, original.spend(1));
    original.limit -= 1;
    original.declaration[0] += 1;
    try e.expectError(error.InvalidMeter, original.spend(1));
    original.declaration[0] -= 1;
    original.access.client[0] += 1;
    try e.expectError(error.InvalidMeter, original.spend(1));
    original.access.client[0] -= 1;
    try original.spend(1);

    witness.owner = null;
    try e.expectError(error.WriterFenced, original.spend(1));
    try e.expectError(error.OutcomeUnknown, original.spend(1));
}

test "peer pipe meter forfeits a reservation with an ambiguous durable decision" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var witness: tests.Witness = .{};
    const config = witness.config();
    try tx.create(a, io, tmp.dir, "meter", config, &.{});
    {
        var store = try tx.open(a, io, tmp.dir, "meter", config);
        defer store.close();
        var first = meter(&store, 100, 64);
        witness.lose_result = true;
        try e.expectError(error.OutcomeUnknown, first.spend(1));
        try e.expectError(error.OutcomeUnknown, first.spend(1));
    }
    witness.lose_result = false;
    var store = try tx.open(a, io, tmp.dir, "meter", config);
    defer store.close();
    var reopened = meter(&store, 100, 64);
    try e.expectEqual(@as(u64, 64), try reopened.reserved());
    try e.expectError(error.WireBudgetExceeded, reopened.spend(37));
    try reopened.spend(36);
    try e.expectEqual(@as(u64, 100), try reopened.reserved());
    try e.expectError(error.WireBudgetExceeded, reopened.spend(1));
}

const Attempt = struct {
    own_meter: Meter,
    start: *std.atomic.Value(bool),
    result: anyerror!void = error.TestNotRun,

    fn run(self: *Attempt) void {
        while (!self.start.load(.acquire)) std.atomic.spinLoopHint();
        self.result = self.own_meter.spend(60);
    }
};

test "peer pipe meter competing reservations cannot spend more than the declaration limit" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var witness: tests.Witness = .{};
    const config = witness.config();
    try tx.create(a, io, tmp.dir, "meter", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "meter", config);
    defer store.close();

    var start: std.atomic.Value(bool) = .init(false);
    var first: Attempt = .{ .own_meter = meter(&store, 100, 64), .start = &start };
    var second: Attempt = .{ .own_meter = meter(&store, 100, 64), .start = &start };
    {
        const first_thread = try std.Thread.spawn(.{}, Attempt.run, .{&first});
        defer first_thread.join();
        const second_thread = std.Thread.spawn(.{}, Attempt.run, .{&second}) catch |err| {
            start.store(true, .release);
            return err;
        };
        start.store(true, .release);
        second_thread.join();
    }
    var successful: usize = 0;
    for ([_]anyerror!void{ first.result, second.result }) |result| {
        if (result) |_| {
            successful += 1;
        } else |err| switch (err) {
            error.WireBudgetExceeded, error.HistoricalReservation, error.CompareFailed, error.OperationConflict => {},
            else => return err,
        }
    }
    try e.expectEqual(@as(usize, 1), successful);
    var extra = meter(&store, 100, 64);
    try e.expectEqual(@as(u64, 64), try extra.reserved());
    try extra.spend(36);
    try e.expectEqual(@as(u64, 100), try extra.reserved());
    try e.expectError(error.WireBudgetExceeded, extra.spend(1));
}

test "peer pipe meter needs a protected writer and guards its reserved namespace" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "plain", tests.plain, &.{});
    var store = try tx.open(a, io, tmp.dir, "plain", tests.plain);
    defer store.close();
    var unprotected = meter(&store, 100, 64);
    try e.expectError(error.WriterRequired, unprotected.spend(1));
    try e.expectError(error.WriterRequired, unprotected.reserved());
    const access = tests.access;
    const hash = try store.stage(access, "arbitrary forged row");
    var commit: tx.types.Commit = .{
        .scope = access.scope,
        .client = access.client,
        .epoch = access.epoch,
        .serial = 1,
        .expected = &.{.{ .key = &meter_key, .generation = 0 }},
        .writes = &.{.{ .key = &meter_key, .address = hash }},
        .reply = hash,
    };
    try e.expectError(error.AccessDenied, store.commit(access, commit));
    commit.expected = &.{};
    commit.writes = &.{};
    commit.facts = &.{.{ .stream = &meter_key, .sequence = 1, .kind = 1, .schema = 1, .payload = hash }};
    try e.expectError(error.AccessDenied, store.commit(access, commit));
}

// BEGIN VECTORS
const observations =
    \\1 32 1
    \\1 32 0
    \\1 64 1
    \\1 64 0
    \\0 64 0
    \\1 87 1
    \\1 87 0
    \\0 87 0
;
// END VECTORS

test "peer pipe meter Bend2 trace matches protected reservations across reopen" {
    const Action = union(enum) { spend: u64, reopen };
    const actions = [_]Action{
        .{ .spend = 10 }, .{ .spend = 12 }, .{ .spend = 25 }, .reopen,
        .{ .spend = 24 }, .{ .spend = 15 }, .{ .spend = 8 },  .{ .spend = 1 },
    };
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var witness: tests.Witness = .{};
    const config = witness.config();
    try tx.create(a, io, tmp.dir, "meter", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "meter", config);
    var opened = true;
    defer if (opened) store.close();
    var live = meter(&store, 87, 32);
    var actual: std.Io.Writer.Allocating = .init(a);
    defer actual.deinit();

    for (actions, 0..) |action, i| {
        const cut = witness.cut;
        var accepted = true;
        switch (action) {
            .spend => |bytes| live.spend(bytes) catch |err| {
                try e.expectEqual(error.WireBudgetExceeded, err);
                accepted = false;
            },
            .reopen => {
                store.close();
                opened = false;
                store = try tx.open(a, io, tmp.dir, "meter", config);
                opened = true;
                live = meter(&store, 87, 32);
            },
        }
        const changed = !std.meta.eql(cut, witness.cut);
        if (i > 0) try actual.writer.writeByte('\n');
        try actual.writer.print("{d} {d} {d}", .{ @intFromBool(accepted), try live.reserved(), @intFromBool(changed) });
    }
    try e.expectEqualStrings(observations, actual.written());
}
