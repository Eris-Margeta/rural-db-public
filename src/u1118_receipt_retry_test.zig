//! C0014: a scoped retry returns the original receipt without a second effect.
const std = @import("std");
const db = @import("engine/database.zig");
const group = @import("engine/commit_group.zig");
const epochs = @import("engine/receipt_epochs.zig");
const state = @import("engine/state.zig");
const intent = @import("engine/intent_codec.zig");
const catalog = @import("sky/catalog.zig");
const events = @import("sky/events.zig");
const fault = @import("storage/grove_fault_io.zig");
const format = @import("storage/grove_format.zig");
const receipts = @import("storage/receipt_log.zig");
const Recovery = @import("storage/grove_recovery.zig").Driver(format);
const Log = receipts.Format2(format);
const t = std.testing;
const a = t.allocator;
const io = t.io;
const Io = std.Io;

const db_options: db.Options = .{
    .journal = .{ .max_payload = 4096, .max_log_bytes = 32 * 1024 },
    .state = .{ .max_receipts = 1024 },
};
const codec_limits: intent.Limits = .{
    .max_encoded_bytes = 4096,
    .max_mutations = 4,
    .max_key_bytes = 256,
    .max_value_bytes = 4096,
};
const local_id: state.RequestId = @splat(1);

fn eventCatalog() !catalog.Catalog {
    var result: catalog.Catalog = .{};
    try result.sources.add(.{ .source_id = "source", .island_id = "island" });
    try result.metrics.add(.{ .id = "rain", .version = 1, .source_metric = "raw", .aggregation = .count });
    return result;
}

fn request(status: db.Status, id: state.RequestId, command: state.Command, logical: ?state.Hash) state.Request {
    return .{
        .receipt_epoch = status.receipt_epoch,
        .context = status.context,
        .request_id = id,
        .request_hash = state.Engine.hashCommand(command),
        .logical_request_hash = logical,
        .command = command,
    };
}

fn eventRequest(scratch: std.mem.Allocator, owner: *db.Database, c: *const catalog.Catalog, units: i64) !state.Request {
    const status = try owner.status();
    var snapshot = try owner.snapshot(1, status.context);
    defer snapshot.deinit();
    const raw: events.Raw = .{ .event_id = "sample", .metric_id = "rain", .metric_version = 1, .units = units, .event_time_ms = 123 };
    const payload = try std.json.Stringify.valueAlloc(scratch, raw, .{});
    var logical: state.Hash = undefined;
    std.crypto.hash.sha2.Sha256.hash(payload, &logical, .{});
    const plan = try events.lower(scratch, &snapshot, c, local_id, logical, "source", &.{raw}, 124, null);
    return request(status, local_id, .{ .batch = .{
        .branch_id = 1,
        .expected_head = snapshot.head,
        .mutations = plan.mutations,
    } }, logical);
}

fn prepareRequest(raw: ?*anyopaque, _: std.mem.Allocator, _: *const state.Engine, _: []const u8) anyerror!group.Decision {
    const original: *const state.Request = @ptrCast(@alignCast(raw.?));
    return .{ .request = original.* };
}

fn prepareReplay(raw: ?*anyopaque, _: std.mem.Allocator, _: *const state.Engine, _: []const u8) anyerror!group.Decision {
    const original: *const state.Request = @ptrCast(@alignCast(raw.?));
    return .{ .replay = .{
        .receipt_epoch = original.receipt_epoch,
        .context = original.context,
        .branch_id = group.receiptScope(original.command),
        .request_id = original.request_id,
        .logical_request_hash = original.logical_request_hash.?,
    } };
}

fn member(original: *state.Request, replay: bool) group.Member {
    return .{ .payload = "", .context = original, .prepare = if (replay) prepareReplay else prepareRequest };
}

fn receiptBytes(expected: state.Receipt, actual: state.Receipt) !void {
    // Serialize the receipt fields so an equality check never reads struct padding.
    const original = try std.json.Stringify.valueAlloc(a, expected, .{});
    defer a.free(original);
    const retry = try std.json.Stringify.valueAlloc(a, actual, .{});
    defer a.free(retry);
    try t.expectEqualSlices(u8, original, retry);
}

fn commitOne(owner: *db.Database, original: *state.Request) !state.Receipt {
    var result = try owner.transactGroup(owner.store_id, &.{member(original, false)});
    defer result.deinit();
    try t.expectEqual(@as(usize, 1), result.stats.accepted);
    try t.expectEqual(@as(usize, 1), result.stats.frames);
    try t.expectEqual(@as(usize, 1), result.stats.syncs);
    try t.expectEqual(.committed, std.meta.activeTag(result.outcomes[0]));
    return result.outcomes[0].committed;
}

fn expectReplayGroup(owner: *db.Database, members: []const group.Member, original: state.Receipt) !void {
    var result = try owner.transactGroup(owner.store_id, members);
    defer result.deinit();
    try t.expectEqual(members.len, result.stats.replayed);
    try t.expectEqual(@as(usize, 0), result.stats.accepted);
    try t.expectEqual(@as(usize, 0), result.stats.frames);
    try t.expectEqual(@as(usize, 0), result.stats.syncs);
    for (result.outcomes) |outcome| {
        try t.expectEqual(.replayed, std.meta.activeTag(outcome));
        try receiptBytes(original, outcome.replayed);
    }
}

fn expectEventState(owner: *db.Database, c: *const catalog.Catalog, original: state.Request) !void {
    const status = try owner.status();
    try t.expectEqual(@as(u64, 1), status.sequence);
    try t.expectEqual(@as(usize, 1), status.receipts);
    try t.expect(!status.recovery_required);
    var snapshot = try owner.snapshot(1, status.context);
    defer snapshot.deinit();
    try t.expectEqual(@as(u64, 1), snapshot.head);
    try t.expectEqual(@as(usize, 1), snapshot.count());
    const event = original.command.batch.mutations[0].create;
    try t.expectEqualStrings(event.value, snapshot.get(event.key) orelse return error.TestExpectedEqual);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const scratch = arena.allocator();
    var accounting = try events.verifyAccounting(scratch, &snapshot, c, null);
    defer accounting.deinit();
    try t.expectEqual(@as(usize, 1), accounting.count);
    try t.expectEqual(event.value.len, accounting.bytes);
    try t.expectEqual(events.Counts{ .accepted = 1, .duplicates = 0 }, try events.replay(scratch, &snapshot, original.request_id, original.logical_request_hash.?));
}

fn expectIntentFrame(log: *db.CapturedLog, original: state.Request) !void {
    try t.expectEqual(@as(u64, 1), log.last_sequence);
    const frame = (try log.next()) orelse return error.TestExpectedEqual;
    try t.expectEqual(.transaction, frame.kind);
    try t.expectEqual(@as(u64, 1), frame.sequence);
    const expected = try intent.encode(a, original, codec_limits);
    defer a.free(expected);
    try t.expectEqualSlices(u8, expected, frame.payload);
    var decoded = try intent.decode(a, frame.payload, codec_limits);
    defer decoded.deinit();
    try t.expectEqualDeep(original, decoded.request);
    try t.expectEqual(null, try log.next());
}

fn expectJournal(owner: *db.Database, before: db.CapturedLog) !void {
    var after = try owner.captureLog();
    defer after.deinit();
    try t.expectEqual(before.last_sequence, after.last_sequence);
    try t.expectEqualSlices(u8, before.bytes, after.bytes);
}

fn repeatEvent(retries: usize) !void {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try db.Database.open(a, io, tmp.dir, "db", db_options);
    defer owner.close();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const c = try eventCatalog();
    var original = try eventRequest(arena.allocator(), &owner, &c, 7);
    const first = try commitOne(&owner, &original);
    try t.expectEqual(@as(u64, 1), first.sequence);
    try t.expectEqual(original.request_id, first.request_id);
    try t.expectEqual(original.logical_request_hash, first.logical_request_hash);
    var journal = try owner.captureLog();
    defer journal.deinit();
    try expectIntentFrame(&journal, original);
    try expectEventState(&owner, &c, original);
    for (0..retries) |i| {
        try expectReplayGroup(&owner, &.{member(&original, i % 2 == 0)}, first);
        try expectEventState(&owner, &c, original);
        try expectJournal(&owner, journal);
    }
}

test "R1118 one retry returns the original receipt and repeats no event" {
    try repeatEvent(1);
}

test "R1118 two retries return the original receipt and repeat no event" {
    try repeatEvent(2);
}

test "R1118 five retries return the original receipt and repeat no event" {
    try repeatEvent(5);
}

test "R1118 a different payload under the same identity is IdempotencyConflict" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try db.Database.open(a, io, tmp.dir, "db", db_options);
    defer owner.close();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const c = try eventCatalog();
    var original = try eventRequest(arena.allocator(), &owner, &c, 7);
    var changed = try eventRequest(arena.allocator(), &owner, &c, 11);
    try t.expectEqual(original.request_id, changed.request_id);
    try t.expect(!std.mem.eql(u8, &original.request_hash, &changed.request_hash));
    try t.expect(!std.mem.eql(u8, &original.logical_request_hash.?, &changed.logical_request_hash.?));
    const first = try commitOne(&owner, &original);
    var journal = try owner.captureLog();
    defer journal.deinit();

    var result = try owner.transactGroup(owner.store_id, &.{ member(&changed, false), member(&changed, true), member(&original, true) });
    defer result.deinit();
    try t.expectEqual(@as(usize, 2), result.stats.rejected);
    try t.expectEqual(@as(usize, 1), result.stats.replayed);
    try t.expectEqual(@as(usize, 0), result.stats.frames);
    try t.expectEqual(@as(usize, 0), result.stats.syncs);
    for (result.outcomes[0..2]) |outcome| {
        try t.expectEqual(.rejected, std.meta.activeTag(outcome));
        try t.expectEqual(error.IdempotencyConflict, outcome.rejected);
    }
    try t.expectEqual(.replayed, std.meta.activeTag(result.outcomes[2]));
    try receiptBytes(first, result.outcomes[2].replayed);
    try expectEventState(&owner, &c, original);
    try expectJournal(&owner, journal);
}

test "R1118 clean reopen restores the event receipt from the intent frame" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const c = try eventCatalog();
    var original: state.Request = undefined;
    var first: state.Receipt = undefined;
    var journal = blk: {
        var owner = try db.Database.open(a, io, tmp.dir, "db", db_options);
        defer owner.close();
        original = try eventRequest(arena.allocator(), &owner, &c, 7);
        first = try commitOne(&owner, &original);
        break :blk try owner.captureLog();
    };
    defer journal.deinit();
    try expectIntentFrame(&journal, original);

    var reopened = try db.Database.open(a, io, tmp.dir, "db", db_options);
    defer reopened.close();
    try expectReplayGroup(&reopened, &.{ member(&original, false), member(&original, true) }, first);
    try expectEventState(&reopened, &c, original);
    try expectJournal(&reopened, journal);
}

test "R1118 a sealed epoch replays its receipt independently of the same local id in the active epoch" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var first_request: state.Request = undefined;
    var second_request: state.Request = undefined;
    var first: state.Receipt = undefined;
    var second: state.Receipt = undefined;
    var journal = blk: {
        var owner = try db.Database.open(a, io, tmp.dir, "db", db_options);
        defer owner.close();
        first_request = request(try owner.status(), local_id, .{ .batch = .{
            .branch_id = 1,
            .expected_head = 0,
            .mutations = &.{.{ .put = .{ .key = "key", .value = "epoch one" } }},
        } }, @splat(1));
        first = try commitOne(&owner, &first_request);
        var rotate = request(try owner.status(), @splat(2), .{ .rotate_receipts = .{ .expected_active = 1, .new_floor = 1 } }, null);
        _ = try commitOne(&owner, &rotate);
        var unbound = first_request;
        unbound.request_id = @splat(3);
        try t.expectError(error.SealedEpoch, owner.transact(owner.store_id, unbound));

        second_request = request(try owner.status(), local_id, .{ .batch = .{
            .branch_id = 1,
            .expected_head = first.head,
            .mutations = &.{.{ .put = .{ .key = "key", .value = "epoch two" } }},
        } }, @splat(2));
        second = try commitOne(&owner, &second_request);
        try t.expectEqual(first.request_id, second.request_id);
        try t.expectEqual(@as(u64, 1), first.receipt_epoch);
        try t.expectEqual(@as(u64, 2), second.receipt_epoch);
        try t.expectEqual(@as(u64, 3), second.sequence);
        break :blk try owner.captureLog();
    };
    defer journal.deinit();

    var reopened = try db.Database.open(a, io, tmp.dir, "db", db_options);
    defer reopened.close();
    try expectReplayGroup(&reopened, &.{member(&first_request, true)}, first);
    try expectReplayGroup(&reopened, &.{member(&second_request, true)}, second);
    const status = try reopened.status();
    try t.expectEqual(@as(u64, 3), status.sequence);
    try t.expectEqual(@as(usize, 3), status.receipts);
    var snapshot = try reopened.snapshot(1, status.context);
    defer snapshot.deinit();
    try t.expectEqual(second.head, snapshot.head);
    try t.expectEqualStrings("epoch two", snapshot.get("key") orelse return error.TestExpectedEqual);
    try expectJournal(&reopened, journal);
}

test "R1118 retry-window admission checks retained identity before seal and capacity" {
    const window: epochs.State = .{ .floor = 2, .active = 3 };
    try t.expectEqual(.replay, try epochs.admit(window, 2, .matching, false));
    try t.expectEqual(.replay, try epochs.admit(window, 3, .matching, false));
    try t.expectError(error.RequestConflict, epochs.admit(window, 2, .conflict, false));
    try t.expectError(error.SealedEpoch, epochs.admit(window, 2, .absent, true));
    try t.expectError(error.ReceiptCapacity, epochs.admit(window, 3, .absent, false));
    try t.expectError(error.ReceiptExpired, epochs.admit(window, 1, .matching, true));
    try t.expectError(error.FutureEpoch, epochs.admit(window, 4, .matching, true));
}

const Cut = struct {
    point: fault.Point,
    action: fault.Action,

    fn visit(raw: *anyopaque, point: format.FaultPoint, ordinal: u64) format.FaultAction {
        const self: *const Cut = @ptrCast(@alignCast(raw));
        if (@intFromEnum(point) != @intFromEnum(self.point) or ordinal != 1) return .proceed;
        return @enumFromInt(@intFromEnum(self.action));
    }

    fn hook(self: *Cut) format.FaultHook {
        return .{ .context = self, .visit = visit };
    }
};

const WalSync = struct {
    threadlocal var armed: ?*WalSync = null;
    target: Io.File.Handle,
    faults: fault.State = .{},
    candidate: ?state.Receipt = null,

    fn sync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        try io.vtable.fileSync(userdata, file);
        if (armed) |self| {
            if (file.handle == self.target) try fault.sync(fault.link(&self.faults), io, file, .file_sync);
        }
    }

    fn prepare(raw: *anyopaque, _: *const state.Engine, staged: *const state.Engine, req: *const state.Request) anyerror!?db.PublicationCandidate {
        const self: *WalSync = @ptrCast(@alignCast(raw));
        self.candidate = (try staged.receipt(req.receipt_epoch, req.request_id)) orelse return error.TestExpectedEqual;
        return null;
    }

    fn finish(_: *anyopaque, _: ?db.PublicationCandidate) void {}
};

test "R1118 a lost group sync reply resolves to the original receipt on recovery" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const c = try eventCatalog();
    var original: state.Request = undefined;
    const first = blk: {
        var vtable = io.vtable.*;
        vtable.fileSync = WalSync.sync;
        var owner = try db.Database.open(a, .{ .userdata = io.userdata, .vtable = &vtable }, tmp.dir, "db", db_options);
        defer owner.close();
        original = try eventRequest(arena.allocator(), &owner, &c, 7);

        var sync: WalSync = .{ .target = owner.backend.wal.journal.file.handle };
        var cut: Cut = .{ .point = .file_sync, .action = .sync_failure };
        const hook = cut.hook();
        sync.faults.attach(format, &hook);
        WalSync.armed = &sync;
        defer WalSync.armed = null;
        var attempt = try owner.transactGroupObserved(owner.store_id, &.{member(&original, false)}, null, .{
            .context = &sync,
            .prepare = WalSync.prepare,
            .publish = WalSync.finish,
            .cancel = WalSync.finish,
        });
        defer attempt.deinit();
        try t.expectEqual(@as(u64, 1), sync.faults.ordinals[@intFromEnum(fault.Point.file_sync)]);
        try t.expectEqual(@as(usize, 1), attempt.stats.unknown);
        try t.expectEqual(.unknown, std.meta.activeTag(attempt.outcomes[0]));
        try t.expectEqual(@as(?anyerror, error.AppendOutcomeUnknown), attempt.outcomes[0].unknown);
        const fenced = try owner.status();
        try t.expect(fenced.recovery_required);
        try t.expectEqual(@as(u64, 0), fenced.sequence);
        try t.expectEqual(@as(usize, 0), fenced.receipts);
        try t.expectError(error.RecoveryRequired, owner.transactGroup(owner.store_id, &.{member(&original, true)}));
        break :blk sync.candidate orelse return error.TestExpectedEqual;
    };

    var reopened = try db.Database.open(a, io, tmp.dir, "db", db_options);
    defer reopened.close();
    var journal = try reopened.captureLog();
    defer journal.deinit();
    try expectIntentFrame(&journal, original);
    try expectReplayGroup(&reopened, &.{ member(&original, true), member(&original, false) }, first);
    try expectEventState(&reopened, &c, original);
    try expectJournal(&reopened, journal);
}

const identity: format.Format = .{ .store_id = @splat(1), .node = "local" };
const at = "2026-11-18T00:00:00Z";

fn write(dir: Io.Dir, path: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, path, .{});
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
    try file.sync(io);
}

fn initReceiptStore(dir: Io.Dir) !Io.File {
    try write(dir, "LOCK", "");
    const lock = try dir.openFile(io, "LOCK", .{ .mode = .read_write });
    errdefer lock.close(io);
    try lock.lock(io, .exclusive);
    const marker = try format.encodeFormat(a, identity);
    defer a.free(marker);
    try write(dir, "FORMAT", marker);
    try dir.createDirPath(io, "log/local");
    try write(dir, "log/heads.bin", &format.legacyRefusalSentinel());
    const empty = try format.encodeCommitSlot(a, .{ .store_id = identity.store_id, .node = identity.node, .generation = 1, .head = .{}, .index = .{} });
    defer a.free(empty);
    try write(dir, "log/local/COMMIT.A", empty);
    return lock;
}

fn expectStoredReceipt(log: *Log, node: []const u8, seq: u64, expected: []const u8) !void {
    const read = try log.read(a, node, seq, 1);
    defer receipts.freeReceipts(a, read);
    try t.expectEqual(@as(usize, 1), read.len);
    const actual = try receipts.v1.receiptText(a, node, read[0]);
    defer a.free(actual);
    try t.expectEqualSlices(u8, expected, actual);
}

fn expectReceiptBoundary(dir: Io.Dir, before: Log.Snapshot) !void {
    const after = try Log.inspect(a, io, dir, identity);
    defer after.deinit(a);
    try t.expectEqualDeep(before.commit, after.commit);
    try t.expectEqualDeep(before.rows, after.rows);
    try t.expectEqual(before.physical_end, after.physical_end);
    try t.expect(!after.unacknowledged_tail);
}

test "R1118 receipt log replay is write-free and a valid conflicting receipt is ChainBroken" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const lock = try initReceiptStore(tmp.dir);
    defer lock.close(io);
    var log = try Log.open(a, io, tmp.dir, identity, .{});
    defer log.close();

    const first = try log.append(identity.node, "event", at, "{\"units\":7}");
    defer receipts.freeReceipt(a, first);
    const expected = try receipts.v1.receiptText(a, identity.node, first);
    defer a.free(expected);
    const before = try Log.inspect(a, io, tmp.dir, identity);
    defer before.deinit(a);
    try t.expectEqual(@as(u64, 1), first.seq);
    try t.expectEqual(@as(u64, 1), log.acknowledgements);
    try t.expectEqual(@as(u64, 1), log.commit_replacements);
    try t.expectEqual(@as(u64, 1), log.frame_writes);

    try t.expectEqual(first.seq, try log.importSegment(identity.node, &.{first}));
    var changed = first;
    changed.body = "{\"units\":11}";
    changed.hash = try receipts.v1.chainHash(a, identity.node, changed.seq, changed.prev, changed.kind, changed.at, changed.body);
    try t.expect(receipts.v1.verifyNext(identity.node, 0, receipts.genesis, changed));
    try t.expectError(error.ChainBroken, log.importSegment(identity.node, &.{changed}));

    try t.expectEqual(first.seq, try log.head(identity.node));
    try expectStoredReceipt(&log, identity.node, first.seq, expected);
    try expectReceiptBoundary(tmp.dir, before);
    try t.expectEqual(@as(u64, 1), log.acknowledgements);
    try t.expectEqual(@as(u64, 1), log.commit_replacements);
    try t.expectEqual(@as(u64, 1), log.frame_writes);
}

test "R1118 a torn recovery audit is repaired and replay preserves the committed receipt" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const lock = try initReceiptStore(tmp.dir);
    defer lock.close(io);
    const first = blk: {
        var log = try Log.open(a, io, tmp.dir, identity, .{});
        defer log.close();
        break :blk try log.append(identity.node, "event", at, "{\"units\":7}");
    };
    defer receipts.freeReceipt(a, first);
    const expected = try receipts.v1.receiptText(a, identity.node, first);
    defer a.free(expected);
    try write(tmp.dir, "log/local/seg-000003.log", "RURALW");

    var interrupted: Recovery = .{ .a = a, .io = io, .store = tmp.dir, .expected = identity, .fence = .writer_and_txlog_held };
    var cut: Cut = .{ .point = .frame_write, .action = .short_write };
    const hook = cut.hook();
    interrupted.fault.attach(format, &hook);
    try t.expectError(error.AppendOutcomeUnknown, interrupted.recoverAndOpen());
    try t.expect(interrupted.poisoned);
    try t.expectEqual(@as(u64, 1), interrupted.fault.ordinals[@intFromEnum(fault.Point.frame_write)]);
    try t.expectEqual(@as(u64, 0), interrupted.audit_commits);
    try t.expectError(error.RecoveryRequired, Log.open(a, io, tmp.dir, identity, .{}));

    var repair: Recovery = .{ .a = a, .io = io, .store = tmp.dir, .expected = identity, .fence = .writer_and_txlog_held };
    var log = try repair.recoverAndOpen();
    defer log.close();
    try t.expectEqual(@as(u64, 1), repair.audit_commits);
    const head = try log.head(identity.node);
    try t.expectEqual(first.seq + 1, head);
    const before = try Log.inspect(a, io, tmp.dir, identity);
    defer before.deinit(a);

    try t.expectEqual(head, try log.importSegment(identity.node, &.{first}));
    try expectStoredReceipt(&log, identity.node, first.seq, expected);
    try expectReceiptBoundary(tmp.dir, before);
    try t.expectEqual(@as(u64, 0), log.acknowledgements);
    try t.expectEqual(@as(u64, 0), log.commit_replacements);
    try t.expectEqual(@as(u64, 0), log.frame_writes);
}
