//! Integration coverage uses the ABI test fixture to reopen a real store.
//! Keep generated build options out of the production storage module.
const std = @import("std");
const grants = @import("grant_envelope.zig");
const receipts = @import("receipt_log.zig");
const journal = @import("grant_journal.zig");
const Book = journal.Book;
const Log = journal.Log;
const Binding = journal.Binding;
const Request = journal.Request;
const max_decisions = journal.max_decisions;
const streamName = journal.streamName;
const apply_kind = "grant_apply_v1";
const test_api = @import("../grove_abi.zig").test_api;

test "conditional append checks a durable cut under the writer fence" {
    try receipts.conditionalAppendTest(@import("grove_format.zig"));
}

const testing = std.testing;
const at0 = "2026-12-29T00:00:00Z";
const at1 = "2026-12-29T00:00:01Z";
const stream = &streamName(@splat(6));
const Fixture = struct {
    tmp: testing.TmpDir,
    h: ?*test_api.Handle = null,

    fn open(self: *Fixture) !*Log {
        var path: [4096]u8 = undefined;
        const len = try self.tmp.dir.realPath(testing.io, &path);
        try testing.expectEqual(@as(i32, 0), test_api.openV1(&path, len, "local", 5, &self.h));
        return &self.h.?.durable.?;
    }
    fn close(self: *Fixture) void {
        test_api.close(self.h);
        self.h = null;
    }
    fn deinit(self: *Fixture) void {
        self.close();
        self.tmp.cleanup();
    }
    fn binding(log: *Log) Binding {
        return .{
            .scope = .{ .store_id = log.identity.store_id, .tenant_id = @splat(1), .domain_id = @splat(2) },
            .resource = .{ .account_id = @splat(3), .unit_id = @splat(4), .location = .{ .provider = @splat(5) } },
            .epoch = 7,
            .root_id = @splat(6),
            .maximum = 100,
            .authority_digest = @splat(7),
        };
    }
    fn allocation(b: Binding, op: grants.Operation, generation: u64, amount: u64) grants.Allocation {
        return .{
            .scope = b.scope,
            .resource = b.resource,
            .reservation_id = @splat(8),
            .parent_reservation_id = b.root_id,
            .previous_generation = generation,
            .operation = op,
            .quantity = amount,
        };
    }
    fn request(serial: u64, changes: []const grants.Allocation) Request {
        return .{ .key = .{ .client = @splat(9), .serial = serial }, .epoch = 7, .evidence = @splat(10), .changes = changes };
    }
};

test "grant journal site-local settlement and replay survive reopen" {
    if (!test_api.v1) return error.SkipZigTest;
    const a = testing.allocator;
    var fixture = Fixture{ .tmp = testing.tmpDir(.{}) };
    defer fixture.deinit();
    var log = try fixture.open();
    const b = Fixture.binding(log);
    const reserve = Fixture.request(1, &.{Fixture.allocation(b, .reserve, 1, 80)});
    const settle = Fixture.request(2, &.{ Fixture.allocation(b, .spend, 1, 27), Fixture.allocation(b, .return_unused, 2, 53) });
    var saved: Log.Cut = undefined;
    {
        try testing.expectError(error.MissingGrant, Book.open(a, log, stream, b));
        var book = try Book.create(a, log, stream, b, at0);
        defer book.deinit();
        try testing.expectError(error.StaleCut, Book.create(a, log, stream, b, at0));
        try testing.expectError(error.SerialGap, book.commit(settle, at0));
        try testing.expectEqual(@as(?Log.Cut, null), try book.resolve(reserve));
        const first = try book.commit(reserve, at0);
        try testing.expect(!first.replayed);
        saved = first.cut;
        const root = (try book.balance(b.root_id)).?;
        try testing.expectEqual(@as(u64, 20), root.free);
        try testing.expectEqual(@as(u64, 80), root.direct);
    }
    fixture.close();
    log = try fixture.open();
    {
        var book = try Book.open(a, log, stream, b);
        defer book.deinit();
        const duplicate = try book.commit(reserve, at1);
        try testing.expect(duplicate.replayed);
        try testing.expectEqualDeep(saved, duplicate.cut);
        var changed = reserve;
        changed.evidence[0] ^= 1;
        try testing.expectError(error.OperationConflict, book.commit(changed, at0));
        changed = Fixture.request(1, &.{Fixture.allocation(b, .reserve, 1, 81)});
        try testing.expectError(error.OperationConflict, book.resolve(changed));
        changed = reserve;
        changed.epoch += 1;
        try testing.expectError(error.WrongEpoch, book.commit(changed, at0));
        const bad = Fixture.request(2, &.{ Fixture.allocation(b, .spend, 1, 27), Fixture.allocation(b, .return_unused, 2, 54) });
        try testing.expectError(error.InvalidQuantity, book.commit(bad, at0));
        try testing.expectEqual(@as(u64, 2), try log.head(stream));
        try testing.expectEqual(@as(u64, 0), (try book.balance(b.root_id)).?.spent);
        try testing.expect(!(try book.commit(settle, at1)).replayed);
    }
    fixture.close();
    log = try fixture.open();
    var book = try Book.open(a, log, stream, b);
    defer book.deinit();
    try testing.expect((try book.commit(settle, at1)).replayed);
    try testing.expectEqualDeep(saved, (try book.resolve(reserve)).?);
    try testing.expectEqual(@as(u64, 3), try log.head(stream));
    const final = (try book.balance(b.root_id)).?;
    try testing.expectEqual(@as(u64, 73), final.free);
    try testing.expectEqual(@as(u64, 0), final.direct);
    try testing.expectEqual(@as(u64, 27), final.spent);
}

test "grant journal fences a stale projection and rejects foreign and malformed history" {
    if (!test_api.v1) return error.SkipZigTest;
    const a = testing.allocator;
    var fixture = Fixture{ .tmp = testing.tmpDir(.{}) };
    defer fixture.deinit();
    const log = try fixture.open();
    const b = Fixture.binding(log);
    try testing.expectError(error.AuditStream, Book.create(a, log, "local", b, at0));
    try testing.expectError(error.AuditStream, Book.create(a, log, "LOCAL", b, at0));
    var book = try Book.create(a, log, stream, b, at0);
    defer book.deinit();
    try testing.expectError(error.WrongStream, Book.create(a, log, "alias", b, at0));
    try testing.expectEqual(@as(u64, 0), try log.head("alias"));
    var other = try Book.open(a, log, stream, b);
    defer other.deinit();
    var foreign = b;
    foreign.scope.tenant_id[0] ^= 1;
    try testing.expectError(error.BindingMismatch, Book.open(a, log, stream, foreign));
    const reserve = Fixture.request(1, &.{Fixture.allocation(b, .reserve, 1, 80)});
    _ = try book.commit(reserve, at0);
    try testing.expectError(error.StaleCut, other.commit(reserve, at1));
    try testing.expectError(error.StaleCut, other.resolve(reserve));
    try testing.expectError(error.StaleCut, other.balance(b.root_id));
    const invalid = try log.append(stream, apply_kind, at1, "{\"data\":\"123\"}");
    defer receipts.freeReceipt(log.base.allocator, invalid);
    try testing.expectError(error.InvalidRecord, Book.open(a, log, stream, b));
}

test "grant journal a failed sync never yields permission from an uncertain handle" {
    if (!test_api.v1) return error.SkipZigTest;
    const a = testing.allocator;
    var fixture = Fixture{ .tmp = testing.tmpDir(.{}) };
    defer fixture.deinit();
    var log = try fixture.open();
    const b = Fixture.binding(log);
    const reserve = Fixture.request(1, &.{Fixture.allocation(b, .reserve, 1, 80)});
    const Fault = struct {
        const io = @import("grove_fault_io.zig");
        fn visit(_: *const anyopaque, point: io.Point, _: u64) io.Action {
            return if (point == .file_sync) .sync_failure else .proceed;
        }
    };
    {
        var book = try Book.create(a, log, stream, b, at0);
        defer book.deinit();
        log.fault = .{ .context = &b, .callback = Fault.visit };
        defer log.fault = .{};
        try testing.expectError(error.AppendOutcomeUnknown, book.commit(reserve, at0));
        try testing.expectError(error.ReopenRequired, book.resolve(reserve));
        try testing.expectError(error.ReopenRequired, book.balance(b.root_id));
    }
    fixture.close();
    log = try fixture.open();
    var recovered = try Book.open(a, log, stream, b);
    defer recovered.deinit();
    const resolved = try recovered.resolve(reserve);
    try testing.expectEqual(resolved != null, (try recovered.commit(reserve, at1)).replayed);
    try testing.expectEqual(@as(u64, 80), (try recovered.balance(b.root_id)).?.direct);
    try testing.expectEqual(@as(u64, 2), try log.head(stream));
}

const fault_io = @import("grove_fault_io.zig");
const StreamFault = struct {
    point: fault_io.Point,
    hit: u32 = 1,
    fired: bool = false,
    fn visit(ctx: *const anyopaque, point: fault_io.Point, _: u64) fault_io.Action {
        const self: *@This() = @ptrCast(@alignCast(@constCast(ctx)));
        if (self.fired or self.point != point) return .proceed;
        self.hit -= 1;
        if (self.hit > 0) return .proceed;
        self.fired = true;
        return switch (point) {
            .parent_create => .no_space,
            .metadata_rename => .rename_failure,
            .frame_write, .metadata_write, .page_write => .short_write,
            else => .sync_failure,
        };
    }
};

test "grant journal first publication survives interrupted stream creation" {
    if (!test_api.v1) return error.SkipZigTest;
    const a = testing.allocator;
    const cuts = [_]StreamFault{
        .{ .point = .parent_create },
        .{ .point = .metadata_write },
        .{ .point = .metadata_sync },
        .{ .point = .publication_sync },
        .{ .point = .parent_sync },
        .{ .point = .parent_sync, .hit = 2 },
        .{ .point = .metadata_rename },
        .{ .point = .publication_sync, .hit = 2 },
        .{ .point = .parent_sync, .hit = 3 },
        .{ .point = .directory_sync },
        .{ .point = .frame_write },
        .{ .point = .file_sync },
        .{ .point = .directory_sync, .hit = 2 },
        .{ .point = .file_sync, .hit = 2 },
        .{ .point = .parent_sync, .hit = 4 },
        .{ .point = .parent_sync, .hit = 5 },
    };
    for (cuts) |cut| {
        var fixture = Fixture{ .tmp = testing.tmpDir(.{}) };
        defer fixture.deinit();
        var log = try fixture.open();
        const b = Fixture.binding(log);
        const prior = try log.append("local", "kept", at0, "{}");
        receipts.freeReceipt(log.base.allocator, prior);
        var fault = cut;
        log.fault = .{ .context = &fault, .callback = StreamFault.visit };
        try testing.expectError(error.AppendOutcomeUnknown, Book.create(a, log, stream, b, at0));
        try testing.expect(fault.fired);
        log.fault = .{};
        fixture.close();
        log = try fixture.open();
        try testing.expect(try log.head("local") >= 1);
        var book = Book.open(a, log, stream, b) catch |err| switch (err) {
            error.MissingGrant => try Book.create(a, log, stream, b, at1),
            else => return err,
        };
        defer book.deinit();
        try testing.expectEqual(@as(u64, 1), try log.head(stream));
        try testing.expectEqual(@as(u64, 100), (try book.balance(b.root_id)).?.free);
    }
}

test "grant journal protects finish space and rolls back allocator failures" {
    if (!test_api.v1) return error.SkipZigTest;
    const a = testing.allocator;
    var fixture = Fixture{ .tmp = testing.tmpDir(.{}) };
    defer fixture.deinit();
    const log = try fixture.open();
    const b = Fixture.binding(log);
    var failing = testing.FailingAllocator.init(a, .{});
    var book = try Book.create(failing.allocator(), log, stream, b, at0);
    defer book.deinit();
    const reserve = Fixture.request(1, &.{Fixture.allocation(b, .reserve, 1, 80)});
    failing.fail_index = failing.alloc_index;
    try testing.expectError(error.OutOfMemory, book.commit(reserve, at0));
    failing.fail_index = std.math.maxInt(usize);
    try testing.expectEqual(@as(u64, 1), try log.head(stream));
    try testing.expectEqual(@as(u64, 100), (try book.balance(b.root_id)).?.free);
    try testing.expectError(error.InvalidRecord, book.commit(reserve, "bad time"));
    try testing.expect(!(try book.commit(reserve, at0)).replayed);
    try Book.checkCapacity(book.rows, max_decisions - 3);
    try testing.expectError(error.Capacity, Book.checkCapacity(book.rows, max_decisions - 2));
    _ = try book.commit(Fixture.request(2, &.{Fixture.allocation(b, .spend, 1, 27)}), at0);
    try Book.checkCapacity(book.rows, max_decisions - 2);
    try testing.expectError(error.Capacity, Book.checkCapacity(book.rows, max_decisions - 1));
    _ = try book.commit(Fixture.request(3, &.{Fixture.allocation(b, .return_unused, 2, 53)}), at0);
    try Book.checkCapacity(book.rows, max_decisions - 1);
    try testing.expectError(error.Capacity, Book.checkCapacity(book.rows, max_decisions));
    const close = grants.Allocation{
        .scope = b.scope,
        .resource = b.resource,
        .reservation_id = b.root_id,
        .parent_reservation_id = null,
        .previous_generation = 4,
        .operation = .close,
        .quantity = 0,
    };
    _ = try book.commit(Fixture.request(4, &.{close}), at0);
    try Book.checkCapacity(book.rows, max_decisions);
    try testing.expect((try book.commit(reserve, at1)).replayed);
}

test "grant journal two clients cannot spend one root twice" {
    if (!test_api.v1) return error.SkipZigTest;
    const a = testing.allocator;
    var fixture = Fixture{ .tmp = testing.tmpDir(.{}) };
    defer fixture.deinit();
    const log = try fixture.open();
    const b = Fixture.binding(log);
    var first = try Book.create(a, log, stream, b, at0);
    defer first.deinit();
    var second = try Book.open(a, log, stream, b);
    defer second.deinit();
    const Race = struct {
        book: *Book,
        id: u8,
        failure: ?anyerror = null,
        fn run(self: *@This()) void {
            var change = Fixture.allocation(self.book.binding, .reserve, 1, 80);
            change.reservation_id = @splat(self.id);
            var req = Fixture.request(1, &.{change});
            req.key.client = @splat(self.id);
            _ = self.book.commit(req, at0) catch |err| {
                self.failure = err;
                return;
            };
        }
    };
    var left = Race{ .book = &first, .id = 41 };
    var right = Race{ .book = &second, .id = 42 };
    const thread = try std.Thread.spawn(.{}, Race.run, .{&left});
    right.run();
    thread.join();
    try testing.expect((left.failure == null) != (right.failure == null));
    try testing.expectEqual(error.StaleCut, left.failure orelse right.failure.?);
    var checked = try Book.open(a, log, stream, b);
    defer checked.deinit();
    try testing.expectEqual(@as(u64, 2), checked.cut.seq);
    try testing.expectEqual(@as(u64, 20), (try checked.balance(b.root_id)).?.free);
    try testing.expectEqual(@as(u64, 80), (try checked.balance(b.root_id)).?.direct);
}

test "conditional append interrupted first import leaves a fenced, retryable peer" {
    if (!test_api.v1) return error.SkipZigTest;
    const a = testing.allocator;
    const node = "peer";
    var batch: [2]receipts.Receipt = undefined;
    var prev = receipts.genesis;
    for (&batch, 1..) |*row, seq| {
        row.* = .{ .seq = seq, .prev = prev, .kind = "t", .at = at0, .body = "{}", .hash = try receipts.v1.chainHash(a, node, seq, prev, "t", at0, "{}") };
        prev = row.hash;
    }
    for ([_]fault_io.Point{ .page_write, .frame_write }) |point| {
        var fixture = Fixture{ .tmp = testing.tmpDir(.{}) };
        defer fixture.deinit();
        var log = try fixture.open();
        log.config.suffix_receipts = 1;
        var fault = StreamFault{ .point = point };
        log.fault = .{ .context = &fault, .callback = StreamFault.visit };
        try testing.expectError(error.AppendOutcomeUnknown, log.importSegment(node, &batch));
        try testing.expect(fault.fired);
        log.fault = .{};
        fixture.close();
        log = try fixture.open();
        try testing.expectEqual(@as(u64, 0), try log.head(node));
        try testing.expectError(error.FollowerNode, log.append(node, "t", at1, "{}"));
        log.config.suffix_receipts = 1;
        try testing.expectEqual(@as(u64, 2), try log.importSegment(node, &batch));
        fixture.close();
        log = try fixture.open();
        try testing.expectEqual(@as(u64, 2), try log.importSegment(node, &batch));
        const rows = try log.read(a, node, 1, 2);
        defer receipts.freeReceipts(a, rows);
        try testing.expectEqualDeep(batch[0..], rows);
    }
}

test "conditional append first queued group is absent after failed directory install" {
    if (!test_api.v1) return error.SkipZigTest;
    var fixture = Fixture{ .tmp = testing.tmpDir(.{}) };
    defer fixture.deinit();
    var log = try fixture.open();
    const node = "queued";
    for (0..2) |_| receipts.freeReceipt(log.base.allocator, try log.appendSoft(node, "t", at0, "{}"));
    var fault = StreamFault{ .point = .metadata_rename };
    log.fault = .{ .context = &fault, .callback = StreamFault.visit };
    try testing.expectError(error.AppendOutcomeUnknown, log.wait(node, 2));
    try testing.expect(fault.fired);
    log.fault = .{};
    fixture.close();
    log = try fixture.open();
    try testing.expectEqual(@as(u64, 0), try log.head(node));
    for (0..2) |_| receipts.freeReceipt(log.base.allocator, try log.appendSoft(node, "t", at0, "{}"));
    try log.wait(node, 2);
    fixture.close();
    log = try fixture.open();
    try testing.expectEqual(@as(u64, 2), try log.head(node));
}

// Columns are reserved, actual, accepted, free, held and spent. The Bend2
// gate regenerates these predictions independently of the storage engine.
const predictions =
    // BEGIN VECTORS
    \\1 0 1 100 0 0
    \\1 1 1 99 0 1
    \\80 27 1 73 0 27
    \\80 79 1 21 0 79
    \\80 80 1 20 0 80
    \\80 81 0 20 80 0
    \\100 0 1 100 0 0
    \\100 100 1 0 0 100
    \\100 101 0 0 100 0
    // END VECTORS
;

test "grant journal Bend2 settlement predictions survive a durable replay" {
    if (!test_api.v1) return error.SkipZigTest;
    const a = testing.allocator;
    var lines = std.mem.tokenizeScalar(u8, predictions, '\n');
    var count: usize = 0;
    while (lines.next()) |line| {
        var fields = std.mem.tokenizeScalar(u8, line, ' ');
        var values: [6]u64 = undefined;
        for (&values) |*value| value.* = try std.fmt.parseInt(u64, fields.next() orelse return error.BadVector, 10);
        if (fields.next() != null or values[2] > 1) return error.BadVector;
        const held = values[0];
        const actual = values[1];
        const accepted = values[2] == 1;
        var fixture = Fixture{ .tmp = testing.tmpDir(.{}) };
        defer fixture.deinit();
        var log = try fixture.open();
        const b = Fixture.binding(log);
        const reserve = Fixture.request(1, &.{Fixture.allocation(b, .reserve, 1, held)});
        const ops = [_]grants.Allocation{
            Fixture.allocation(b, .spend, 1, actual),
            Fixture.allocation(b, .return_unused, 2, held -| actual),
        };
        const settle = Fixture.request(2, ops[0..if (actual < held) @as(usize, 2) else 1]);
        {
            var book = try Book.create(a, log, stream, b, at0);
            defer book.deinit();
            _ = try book.commit(reserve, at0);
            if (accepted) {
                try testing.expect(!(try book.commit(settle, at1)).replayed);
            } else {
                try testing.expectError(error.SettlementExceedsMaximum, book.commit(settle, at1));
            }
        }
        fixture.close();
        log = try fixture.open();
        var book = try Book.open(a, log, stream, b);
        defer book.deinit();
        try testing.expect((try book.commit(reserve, at1)).replayed);
        try testing.expectEqual(accepted, (try book.resolve(settle)) != null);
        const root = (try book.balance(b.root_id)).?;
        try testing.expectEqual(values[3], root.free);
        try testing.expectEqual(values[4], root.direct);
        try testing.expectEqual(values[5], root.spent);
        count += 1;
    }
    try testing.expectEqual(@as(usize, 9), count);
}

test "grant journal finish-credit exhaustion refuses a whole decision and preserves the held reservation on reopen" {
    if (!test_api.v1) return error.SkipZigTest;
    const a = testing.allocator;
    var fixture = Fixture{ .tmp = testing.tmpDir(.{}) };
    defer fixture.deinit();
    var log = try fixture.open();
    const filler_count = 2038;
    var binding = Fixture.binding(log);
    binding.maximum += filler_count;
    const held_id = Fixture.allocation(binding, .reserve, 1, 80).reservation_id;
    const refused_id: grants.Id = @splat(11);
    var serial: u64 = 1;
    var prior: Log.Cut = undefined;
    var root: grants.Row = undefined;
    var held: grants.Row = undefined;
    {
        var book = try Book.create(a, log, stream, binding, at0);
        defer book.deinit();
        const reserve = Fixture.request(serial, &.{Fixture.allocation(binding, .reserve, 1, 80)});
        _ = try book.commit(reserve, at0);
        serial += 1;

        // A live direct reservation needs one decision each for settlement
        // and return. Fill that debt in batches, with only 17 durable appends.
        var changes: [journal.max_changes]grants.Allocation = undefined;
        var generation: u64 = 2;
        var filled: usize = 0;
        while (filled < filler_count) {
            const count = @min(changes.len, filler_count - filled);
            for (changes[0..count], 0..) |*change, j| {
                var id: grants.Id = @splat(0);
                std.mem.writeInt(u64, id[8..16], filled + j + 1, .big);
                change.* = Fixture.allocation(binding, .reserve, generation, 1);
                change.reservation_id = id;
                generation += 1;
            }
            const result = try book.commit(Fixture.request(serial, changes[0..count]), at0);
            try testing.expect(!result.replayed);
            serial += 1;
            filled += count;
        }
        try testing.expectEqual(filler_count + 2, book.rows.len);
        prior = book.cut;
        // The root also reserves one close decision. The first receipt
        // initializes the journal and does not count against this limit.
        try testing.expectEqual(max_decisions, prior.seq - 1 + 2 * (filler_count + 1) + 1);
        root = (try book.balance(binding.root_id)).?;
        held = (try book.balance(held_id)).?;
        try testing.expectEqual(20, root.free);
        try testing.expectEqual(filler_count + 80, root.direct);
        try testing.expectEqual(0, root.spent);
        try testing.expectEqual(.open, held.status);
        try testing.expectEqual(80, held.free);
    }

    // Settlement would spend 27 and free one reserved decision. The new
    // reservation needs two further decisions, exceeding the durable cap.
    const spend = Fixture.allocation(binding, .spend, held.generation, 27);
    var extra = Fixture.allocation(binding, .reserve, root.generation + 1, 1);
    extra.reservation_id = refused_id;
    const refused = Fixture.request(serial, &.{ spend, extra });
    const check = struct {
        fn unchanged(book: *Book, request: Request, cut: Log.Cut, old_root: grants.Row, old_held: grants.Row, new_id: grants.Id) !void {
            try testing.expectEqualDeep(cut, book.cut);
            try testing.expectEqual(cut.seq, try book.log.head(stream));
            try testing.expectEqual(filler_count + 2, book.rows.len);
            try testing.expectEqualDeep(old_root, (try book.balance(old_root.reservation_id)).?);
            try testing.expectEqualDeep(old_held, (try book.balance(old_held.reservation_id)).?);
            try testing.expectEqual(null, try book.balance(new_id));
            try testing.expectEqual(null, try book.resolve(request));
        }
    };
    {
        var book = try Book.open(a, log, stream, binding);
        defer book.deinit();
        try testing.expectError(error.Capacity, book.commit(refused, at1));
        try check.unchanged(&book, refused, prior, root, held, refused_id);
    }

    fixture.close();
    log = try fixture.open();
    const settle = Fixture.request(serial, &.{spend});
    const finish = Fixture.request(serial + 1, &.{Fixture.allocation(binding, .return_unused, held.generation + 1, 53)});
    var settled: Log.Cut = undefined;
    var finished: Log.Cut = undefined;
    {
        var book = try Book.open(a, log, stream, binding);
        defer book.deinit();
        try check.unchanged(&book, refused, prior, root, held, refused_id);
        try testing.expectError(error.Capacity, book.commit(refused, at1));
        try check.unchanged(&book, refused, prior, root, held, refused_id);

        // Each action spends exactly one of the held finish credits. The
        // rejected request did not consume this serial or announce a debit.
        const first = try book.commit(settle, at1);
        try testing.expect(!first.replayed);
        settled = first.cut;
        try testing.expectEqual(prior.seq + 1, settled.seq);
        const mid_root = (try book.balance(binding.root_id)).?;
        try testing.expectEqual(20, mid_root.free);
        try testing.expectEqual(filler_count + 53, mid_root.direct);
        try testing.expectEqual(27, mid_root.spent);
        const mid_held = (try book.balance(held_id)).?;
        try testing.expectEqual(.settled, mid_held.status);
        try testing.expectEqual(53, mid_held.free);

        const last = try book.commit(finish, at1);
        try testing.expect(!last.replayed);
        finished = last.cut;
        try testing.expectEqual(settled.seq + 1, finished.seq);
        try testing.expectEqual(filler_count + 2, book.rows.len);
    }
    fixture.close();
    log = try fixture.open();
    var book = try Book.open(a, log, stream, binding);
    defer book.deinit();
    const spent = try book.commit(settle, at1);
    try testing.expect(spent.replayed);
    try testing.expectEqualDeep(settled, spent.cut);
    const replay = try book.commit(finish, at1);
    try testing.expect(replay.replayed);
    try testing.expectEqualDeep(finished, replay.cut);
    try testing.expectEqual(finished.seq, try log.head(stream));
    const final_root = (try book.balance(binding.root_id)).?;
    try testing.expectEqual(73, final_root.free);
    try testing.expectEqual(filler_count, final_root.direct);
    try testing.expectEqual(27, final_root.spent);
    const final_held = (try book.balance(held_id)).?;
    try testing.expectEqual(.returned, final_held.status);
    try testing.expectEqual(27, final_held.spent);
    try testing.expectEqual(null, try book.balance(refused_id));
}
