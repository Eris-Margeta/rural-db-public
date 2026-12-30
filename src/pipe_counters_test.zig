const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const slots = @import("storage/transaction_slots.zig");
const pipe = @import("service/pipe_counters.zig");
const e = std.testing;
const a = e.allocator;
const io = e.io;

pub const plain: tx.Config = .{
    .scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) },
    .epoch = 7,
    .authority = @splat(4),
    .max_replies = 1,
};
pub const access: tx.Access = .{
    .scope = plain.scope,
    .epoch = plain.epoch,
    .authority = plain.authority,
    .client = @splat(5),
    .read = true,
    .write = true,
    .maintain = true,
};
const local = [_]u8{6} ** 32;
const first_peer = [_]u8{7} ** 32;
const second_peer = [_]u8{8} ** 32;

// Models an independent durable cut across closure and restore of the real
// transaction directories. The test owns this witness on one host. Calls
// from concurrent journal attempts are serialized by their Store.
pub const Witness = struct {
    identity: ?tx.writer.Identity = null,
    cut: ?slots.Slot = null,
    owner: ?tx.types.Id = null,
    lose_result: bool = false,

    pub fn config(self: *Witness) tx.Config {
        var result = plain;
        result.writer = .{ .context = self, .current = current, .acquire = acquire, .check = check, .decide = decide, .release = release };
        return result;
    }

    fn current(context: *anyopaque, identity: tx.writer.Identity) !slots.Slot {
        const self: *Witness = @ptrCast(@alignCast(context));
        if (self.identity == null) {
            self.identity = identity;
            self.cut = .{ .scope = identity.scope, .epoch = identity.epoch, .generation = 0, .descriptor = identity.genesis, .previous = null };
        }
        if (!std.meta.eql(self.identity.?, identity)) return error.TestWrongIdentity;
        return self.cut.?;
    }

    fn acquire(context: *anyopaque, identity: tx.writer.Identity, cut: slots.Slot, life: tx.types.Id) !void {
        const self: *Witness = @ptrCast(@alignCast(context));
        if (!std.meta.eql(try current(context, identity), cut) or self.owner != null) return error.TestWrongPredecessor;
        self.owner = life;
    }

    fn check(context: *anyopaque, identity: tx.writer.Identity, cut: slots.Slot, life: tx.types.Id) !bool {
        const self: *Witness = @ptrCast(@alignCast(context));
        return std.meta.eql(try current(context, identity), cut) and
            std.meta.eql(self.owner, @as(?tx.types.Id, life));
    }

    fn decide(context: *anyopaque, identity: tx.writer.Identity, cut: slots.Slot, life: tx.types.Id, next: slots.Slot) !void {
        const self: *Witness = @ptrCast(@alignCast(context));
        if (!try check(context, identity, cut, life) or next.generation != cut.generation + 1 or
            !std.meta.eql(next.previous, @as(?tx.types.Hash, cut.descriptor))) return error.TestWrongSuccessor;
        self.cut = next;
        if (self.lose_result) return error.TestLostResult;
    }

    fn release(context: *anyopaque, identity: tx.writer.Identity, life: tx.types.Id) void {
        const self: *Witness = @ptrCast(@alignCast(context));
        if (std.meta.eql(self.identity, @as(?tx.writer.Identity, identity)) and
            std.meta.eql(self.owner, @as(?tx.types.Id, life))) self.owner = null;
    }
};

pub fn journal(store: *tx.Store) pipe.Journal {
    return .{ .store = store, .access = access, .local = local };
}

test "peer pipe counter reserves one node-wide index and retains both directional floors on reopen" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var witness: Witness = .{};
    const config = witness.config();
    try tx.create(a, io, tmp.dir, "journal", config, &.{});
    var latest: pipe.Ticket = undefined;
    {
        var store = try tx.open(a, io, tmp.dir, "journal", config);
        defer store.close();
        const counters = journal(&store);
        try e.expectError(error.CounterReplayed, counters.accept(first_peer, 0));
        const outbound = try counters.begin(first_peer);
        try e.expectEqual(pipe.Ticket{ .counter = 1, .index = 1 }, outbound);
        const other = try counters.begin(second_peer);
        try e.expectEqual(pipe.Ticket{ .counter = 1, .index = 2 }, other);
        try e.expect(try counters.current(first_peer, false, outbound));
        try e.expect(!try counters.current(second_peer, false, outbound));
        try e.expect(!try counters.current(first_peer, true, outbound));
        const inbound = try counters.accept(first_peer, std.math.maxInt(u64));
        try e.expectEqual(pipe.Ticket{ .counter = std.math.maxInt(u64), .index = 3 }, inbound);
        try e.expect(try counters.current(first_peer, true, inbound));
        try e.expect(!try counters.current(first_peer, false, outbound));
        latest = try counters.begin(first_peer);
        try e.expectEqual(pipe.Ticket{ .counter = 2, .index = 4 }, latest);
        try e.expect(!try counters.current(first_peer, true, inbound));
    }
    var reopened = try tx.open(a, io, tmp.dir, "journal", config);
    defer reopened.close();
    const counters = journal(&reopened);
    try e.expect(try counters.current(first_peer, false, latest));
    try e.expectError(error.CounterReplayed, counters.accept(first_peer, std.math.maxInt(u64)));
    try e.expectError(error.CounterReplayed, counters.accept(first_peer, 1));
    try e.expectEqual(pipe.Ticket{ .counter = 3, .index = 5 }, try counters.begin(first_peer));
    try e.expectEqual(pipe.Ticket{ .counter = 1, .index = 6 }, try counters.accept(second_peer, 1));
    try e.expect(!try counters.current(first_peer, false, latest));
}

test "peer pipe counter rejects a restored predecessor below the independent cut" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var witness: Witness = .{};
    const config = witness.config();
    try tx.create(a, io, tmp.dir, "journal", config, &.{});
    try tx.createProtected(a, io, tmp.dir, "stale", plain, &.{});
    {
        var store = try tx.open(a, io, tmp.dir, "journal", config);
        defer store.close();
        _ = try journal(&store).accept(first_peer, 10);
    }
    try e.expectError(error.Corrupt, tx.open(a, io, tmp.dir, "stale", config));
    try e.expectEqual(@as(?tx.types.Id, null), witness.owner);
}

test "peer pipe counter spends an ambiguously committed reservation and releases no ticket" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var witness: Witness = .{};
    const config = witness.config();
    try tx.create(a, io, tmp.dir, "journal", config, &.{});
    {
        var store = try tx.open(a, io, tmp.dir, "journal", config);
        defer store.close();
        const counters = journal(&store);
        witness.lose_result = true;
        try e.expectError(error.OutcomeUnknown, counters.accept(first_peer, 42));
        try e.expectError(error.OutcomeUnknown, counters.begin(second_peer));
        try e.expectError(error.OutcomeUnknown, counters.current(first_peer, true, .{ .counter = 42, .index = 1 }));
    }
    witness.lose_result = false;
    var reopened = try tx.open(a, io, tmp.dir, "journal", config);
    defer reopened.close();
    const counters = journal(&reopened);
    try e.expectError(error.CounterReplayed, counters.accept(first_peer, 42));
    try e.expectEqual(pipe.Ticket{ .counter = 43, .index = 2 }, try counters.accept(first_peer, 43));
}

const Attempt = struct {
    counters: pipe.Journal,
    start: *std.atomic.Value(bool),
    result: anyerror!pipe.Ticket = error.TestNotRun,

    fn run(self: *Attempt) void {
        while (!self.start.load(.acquire)) std.atomic.spinLoopHint();
        self.result = self.counters.accept(first_peer, 9);
    }
};

test "peer pipe counter competing accepts release exactly one ticket" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var witness: Witness = .{};
    const config = witness.config();
    try tx.create(a, io, tmp.dir, "journal", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "journal", config);
    defer store.close();
    var start: std.atomic.Value(bool) = .init(false);
    const counters = journal(&store);
    var first: Attempt = .{ .counters = counters, .start = &start };
    var second = first;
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
    var successes: usize = 0;
    for ([_]anyerror!pipe.Ticket{ first.result, second.result }) |result| {
        if (result) |ticket| {
            successes += 1;
            try e.expectEqual(pipe.Ticket{ .counter = 9, .index = 1 }, ticket);
        } else |err| switch (err) {
            error.CounterReplayed, error.HistoricalTicket, error.CompareFailed, error.OperationConflict => {},
            else => return err,
        }
    }
    try e.expectEqual(1, successes);
    try e.expectEqual(pipe.Ticket{ .counter = 1, .index = 2 }, try counters.begin(second_peer));
}

test "peer pipe counter requires a protected store and rejects raw journal writes" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "plain", plain, &.{});
    var store = try tx.open(a, io, tmp.dir, "plain", plain);
    defer store.close();
    try e.expectError(error.WriterRequired, journal(&store).begin(first_peer));
    const key = "\x00rural/pipe-counters/1/index/".* ++ local;
    const hash = try store.stage(access, "invalid floor");
    try e.expectError(error.AccessDenied, store.commit(access, .{
        .scope = access.scope,
        .client = access.client,
        .epoch = access.epoch,
        .serial = 1,
        .expected = &.{.{ .key = &key, .generation = 0 }},
        .writes = &.{.{ .key = &key, .address = hash }},
        .reply = hash,
    }));
}

// BEGIN VECTORS
const observations =
    \\1 1 1 0 0 0 1
    \\1 2 1 0 1 0 1
    \\1 3 1 7 1 0 0
    \\0 3 1 7 1 0 0
    \\0 3 1 7 1 0 0
    \\1 4 2 7 1 0 0
    \\1 5 2 7 1 2 0
;
// END VECTORS

// Inspect the committed RPC1 bytes independently of the journal's decoder.
// Reopening after each input discards all process-local state in the journal.
fn inspect(store: *tx.Store, key: []const u8) ![3]u64 {
    const head = try store.describe(access, .{ .scope = access.scope });
    const page = try store.readAt(access, .{ .scope = access.scope, .generation = head.generation, .keys = &.{key}, .credit = 512 });
    defer page.deinit(a);
    try e.expectEqual(1, page.entries.len);
    const value = page.entries[0].value;
    const address = value.address orelse return .{ 0, 0, 0 };
    const bytes = try store.boundPayload(access, key, value.generation, address, 89);
    defer a.free(bytes);
    try e.expectEqual(89, bytes.len);
    try e.expectEqualSlices(u8, "RPC1", bytes[0..4]);
    return .{ std.mem.readInt(u64, bytes[68..76], .little), std.mem.readInt(u64, bytes[76..84], .little), std.mem.readInt(u32, bytes[84..88], .little) };
}

test "peer pipe counter Bend2 observations match protected bytes after each reopen" {
    const actions = [_]struct { peer: [32]u8, inbound: ?u64 = null }{
        .{ .peer = first_peer },                .{ .peer = second_peer },              .{ .peer = first_peer, .inbound = 7 },
        .{ .peer = first_peer, .inbound = 7 },  .{ .peer = first_peer, .inbound = 5 }, .{ .peer = first_peer },
        .{ .peer = second_peer, .inbound = 2 },
    };
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var witness: Witness = .{};
    const config = witness.config();
    try tx.create(a, io, tmp.dir, "journal", config, &.{});
    var actual: std.Io.Writer.Allocating = .init(a);
    defer actual.deinit();
    var original: ?pipe.Ticket = null;
    for (actions, 0..) |action, i| {
        var admitted = true;
        {
            var store = try tx.open(a, io, tmp.dir, "journal", config);
            defer store.close();
            const j = journal(&store);
            const result = if (action.inbound) |n| j.accept(action.peer, n) else j.begin(action.peer);
            if (result) |ticket| {
                if (i == 0) original = ticket;
            } else |err| {
                try e.expectEqual(error.CounterReplayed, err);
                admitted = false;
            }
        }
        var disk = try tx.open(a, io, tmp.dir, "journal", config);
        defer disk.close();
        const index = try inspect(&disk, &("\x00rural/pipe-counters/1/index/".* ++ local));
        const first = try inspect(&disk, &("\x00rural/pipe-counters/1/peer/".* ++ local ++ first_peer));
        const second = try inspect(&disk, &("\x00rural/pipe-counters/1/peer/".* ++ local ++ second_peer));
        const still_current = try journal(&disk).current(first_peer, false, original orelse return error.MissingTicket);
        if (i > 0) try actual.writer.writeByte('\n');
        try actual.writer.print("{d} {d} {d} {d} {d} {d} {d}", .{ @intFromBool(admitted), index[2], first[0], first[1], second[0], second[1], @intFromBool(still_current) });
    }
    try e.expectEqualStrings(observations, actual.written());
}
