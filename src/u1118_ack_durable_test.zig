//! Process-crash publication, receipt capacity, and WAL version refusal.
const std = @import("std");
const builtin = @import("builtin");
const db = @import("engine/database.zig");
const intent = @import("engine/intent_codec.zig");
const state = @import("engine/state.zig");
const frame = @import("storage/frame.zig");
const fault = @import("storage/grove_fault_io.zig");
const format = @import("storage/grove_format.zig");
const journal = @import("storage/journal.zig");
const store_limits = @import("storage/store_limits.zig");
const t = std.testing;
const a = t.allocator;
const io = t.io;
const Io = std.Io;

const store = "db";
const key = "balance";
const value = "7";
const mutation = [_]state.Mutation{.{ .put = .{ .key = key, .value = value } }};
const overflow = [_]state.Mutation{.{ .put = .{ .key = key, .value = "99" } }};
const cap = store_limits.min_max_receipts;
const options: db.Options = .{
    .journal = .{ .max_payload = 4096, .max_log_bytes = 1024 * 1024, .torn_tail = .repair_unacknowledged },
    .state = .{ .max_receipts = cap },
};

fn request(status: db.Status, id: u64, head: u64, mutations: []const state.Mutation) state.Request {
    var identity: state.RequestId = @splat(0);
    std.mem.writeInt(u64, identity[0..8], id, .little);
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = mutations } };
    return .{
        .receipt_epoch = status.receipt_epoch,
        .context = status.context,
        .request_id = identity,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    };
}

fn expectState(owner: *db.Database, sequence: u64, records: usize, receipts: usize) !void {
    const status = try owner.status();
    try t.expect(!status.recovery_required);
    try t.expectEqual(sequence, status.sequence);
    try t.expectEqual(receipts, status.receipts);
    var snapshot = try owner.snapshot(1, status.context);
    defer snapshot.deinit();
    try t.expectEqual(sequence, snapshot.head);
    try t.expectEqual(records, snapshot.count());
    if (records != 0) try t.expectEqualStrings(value, snapshot.get(key) orelse return error.TestUnexpectedResult);
}

fn expectRetry(owner: *db.Database, original: state.Request, receipt: state.Receipt) !void {
    const result = try owner.transact(owner.store_id, original);
    try t.expect(result.replayed);
    try t.expectEqualDeep(receipt, result.receipt);
}

test "C101 invalid intent never reaches the journal" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try db.Database.open(a, io, tmp.dir, store, options);
    defer owner.close();
    var before = try owner.captureLog();
    defer before.deinit();

    var invalid = request(try owner.status(), 1, 0, &mutation);
    invalid.request_hash[0] ^= 1;
    try t.expectError(error.InvalidRequestHash, owner.transact(owner.store_id, invalid));
    try expectState(&owner, 0, 0, 0);
    try t.expectEqual(null, try owner.receipt(owner.store_id, invalid.receipt_epoch, invalid.request_id, invalid.context));
    var after = try owner.captureLog();
    defer after.deinit();
    try t.expectEqualSlices(u8, before.bytes, after.bytes);
}

const Cut = enum { before_publish, before_ack };

const Crash = struct {
    threadlocal var active: *Crash = undefined;

    owner: *db.Database,
    cut: Cut,
    expected: state.Receipt,
    underlying: Io,
    synced: bool = false,
    journal_boundary: bool = false,

    fn sync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        const self = active;
        try self.underlying.vtable.fileSync(userdata, file);
        if (file.handle == self.owner.backend.wal.journal.file.handle) self.synced = true;
    }

    fn expectPublished(self: *const Crash, published: bool) !void {
        try t.expect(self.synced);
        // The observer runs with the publication mutex held. Inspect the
        // actual Engine root directly so we do not reenter Database.
        const engine = &self.owner.backend.wal.engine;
        try t.expectEqual(@as(u64, if (published) 1 else 0), engine.lastSequence());
        const receipt = try engine.receipt(self.expected.receipt_epoch, self.expected.request_id);
        try t.expectEqualDeep(if (published) @as(?state.Receipt, self.expected) else null, receipt);
        var snapshot = try engine.snapshot(1);
        defer snapshot.deinit();
        if (published) {
            try t.expectEqualStrings(value, snapshot.get(key) orelse return error.TestUnexpectedResult);
        } else try t.expectEqual(null, snapshot.get(key));
    }

    fn journalCut(raw: *anyopaque, point: format.FaultPoint, _: u64) format.FaultAction {
        if (point != .acknowledge) return .proceed;
        const self: *Crash = @ptrCast(@alignCast(raw));
        // Journal acknowledgement precedes Database publication and caller ack.
        self.expectPublished(false) catch |err| childFailure(err);
        self.journal_boundary = true;
        return if (self.cut == .before_publish) .crash else .proceed;
    }

    fn prepare(_: *anyopaque, _: *const state.Engine, _: *const state.Engine, _: *const state.Request) !?db.PublicationCandidate {
        return null;
    }

    fn cancel(_: *anyopaque, _: ?db.PublicationCandidate) void {}

    fn publish(raw: *anyopaque, _: ?db.PublicationCandidate) void {
        const self: *Crash = @ptrCast(@alignCast(raw));
        t.expect(self.cut == .before_ack and self.journal_boundary) catch |err| childFailure(err);
        self.expectPublished(true) catch |err| childFailure(err);
        fault.killProcess();
    }
};

fn childFailure(err: anyerror) noreturn {
    std.debug.print("publication cut: {s}\n", .{@errorName(err)});
    std.os.linux.exit_group(91);
}

fn crashChild(parent: Io.Dir, cut: Cut, original: state.Request, expected: state.Receipt) !void {
    var threaded: Io.Threaded = .init_single_threaded;
    const underlying = threaded.io();
    var owner = try db.Database.open(std.heap.page_allocator, underlying, parent, store, options);
    defer owner.close();
    var crash: Crash = .{ .owner = &owner, .cut = cut, .expected = expected, .underlying = underlying };
    Crash.active = &crash;
    var vtable = underlying.vtable.*;
    vtable.fileSync = Crash.sync;
    owner.backend.wal.journal.io = .{ .userdata = underlying.userdata, .vtable = &vtable };
    const hook: format.FaultHook = .{ .context = &crash, .visit = Crash.journalCut };
    owner.backend.wal.journal.fault.attach(format, &hook);
    const observer: db.PublicationObserver = .{
        .context = &crash,
        .prepare = Crash.prepare,
        .publish = Crash.publish,
        .cancel = Crash.cancel,
    };
    _ = try owner.transactObserved(owner.store_id, original, null, observer);
    return error.MissedProcessCut;
}

fn expectCrashRecovery(cut: Cut) !void {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const original = blk: {
        var owner = try db.Database.open(a, io, tmp.dir, store, options);
        defer owner.close();
        var original = request(try owner.status(), 1, 0, &mutation);
        original.logical_request_hash = @splat(42);
        break :blk original;
    };
    const expected: state.Receipt = .{
        .receipt_epoch = original.receipt_epoch,
        .sequence = 1,
        .branch_id = 1,
        .head = 1,
        .kind = .batch,
        .request_id = original.request_id,
        .request_hash = original.request_hash,
        .logical_request_hash = original.logical_request_hash,
    };

    const linux = std.os.linux;
    const pid = linux.fork();
    try t.expectEqual(.SUCCESS, std.posix.errno(pid));
    if (pid == 0) {
        crashChild(tmp.dir, cut, original, expected) catch |err| childFailure(err);
        unreachable;
    }
    var status: u32 = 0;
    while (true) {
        const waited = linux.waitpid(@intCast(pid), &status, 0);
        if (std.posix.errno(waited) == .INTR) continue;
        try t.expectEqual(pid, waited);
        break;
    }
    try t.expect(linux.W.IFSIGNALED(status));
    try t.expectEqual(linux.SIG.KILL, linux.W.TERMSIG(status));

    var owner = try db.Database.open(a, io, tmp.dir, store, options);
    defer owner.close();
    try expectState(&owner, 1, 1, 1);
    const recovered = try owner.receipt(owner.store_id, original.receipt_epoch, original.request_id, original.context);
    try t.expectEqualDeep(@as(?state.Receipt, expected), recovered);
    try expectRetry(&owner, original, expected);
    try expectState(&owner, 1, 1, 1);

    var log = try owner.captureLog();
    defer log.deinit();
    const entry = (try log.next()) orelse return error.TestUnexpectedResult;
    try t.expectEqual(.transaction, entry.kind);
    try t.expectEqual(@as(u64, 1), entry.sequence);
    const encoded = try intent.encode(a, original, .{
        .max_encoded_bytes = options.journal.max_payload,
        .max_mutations = options.state.max_mutations,
        .max_key_bytes = options.state.max_key_bytes,
        .max_value_bytes = options.state.max_value_bytes,
    });
    defer a.free(encoded);
    try t.expectEqualSlices(u8, encoded, entry.payload);
    try t.expectEqual(null, try log.next());
}

test "C101 cut after WAL sync and before publication replays one effect" {
    try expectCrashRecovery(.before_publish);
}

test "C101 cut after publication and before caller ack replays one effect" {
    try expectCrashRecovery(.before_ack);
}

fn expectFull(owner: *db.Database, initial: db.Status, originals: []const state.Receipt) !void {
    var before = try owner.captureLog();
    defer before.deinit();
    const refused = request(initial, cap + 1, cap, &overflow);
    try t.expectError(error.ReceiptCapacity, owner.transact(owner.store_id, refused));
    try t.expectError(error.ReceiptCapacity, owner.receipt(owner.store_id, refused.receipt_epoch, refused.request_id, refused.context));
    for (originals, 0..) |expected, index| {
        const prior = request(initial, index + 1, index, &mutation);
        try t.expectEqualDeep(@as(?state.Receipt, expected), try owner.receipt(owner.store_id, prior.receipt_epoch, prior.request_id, prior.context));
    }
    try expectRetry(owner, request(initial, 1, 0, &mutation), originals[0]);
    try expectRetry(owner, request(initial, cap, cap - 1, &mutation), originals[cap - 1]);
    try expectState(owner, cap, 1, cap);
    var after = try owner.captureLog();
    defer after.deinit();
    try t.expectEqualSlices(u8, before.bytes, after.bytes);
}

test "C057 C116 a full receipt table refuses and retains every receipt across reopen" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const originals = try a.alloc(state.Receipt, cap);
    defer a.free(originals);
    const initial = blk: {
        var owner = try db.Database.open(a, io, tmp.dir, store, options);
        defer owner.close();
        const initial = try owner.status();
        for (originals, 0..) |*receipt, index| {
            const result = try owner.transact(owner.store_id, request(initial, index + 1, index, &mutation));
            try t.expect(!result.replayed);
            try t.expectEqual(index + 1, result.receipt.sequence);
            receipt.* = result.receipt;
        }
        try expectFull(&owner, initial, originals);
        break :blk initial;
    };

    var reopen = options;
    reopen.state.max_receipts = cap + 1;
    var owner = try db.Database.open(a, io, tmp.dir, store, reopen);
    defer owner.close();
    try expectFull(&owner, initial, originals);
}

test "C116 a fresh database persists the 100000 receipt default" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const defaults: db.Options = .{ .journal = options.journal };
    var owner = try db.Database.open(a, io, tmp.dir, store, defaults);
    defer owner.close();
    try t.expectEqual(@as(?usize, 100_000), try store_limits.read(io, owner.backend.wal.journal.dir));
}

fn expectVersionRefusal(version: u32, payload_len: usize) !void {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    {
        var owner = try db.Database.open(a, io, tmp.dir, store, options);
        defer owner.close();
        _ = try owner.transact(owner.store_id, request(try owner.status(), 1, 0, &mutation));
    }
    const dir = try tmp.dir.openDir(io, store, .{ .iterate = true });
    defer dir.close(io);
    const bound: Io.Limit = .limited(options.journal.max_log_bytes);
    const original = try dir.readFileAlloc(io, journal.file_name, a, bound);
    defer a.free(original);
    const limits = try dir.readFileAlloc(io, store_limits.file_name, a, .limited(store_limits.file_size + 1));
    defer a.free(limits);
    const lock = try dir.readFileAlloc(io, journal.lock_name, a, bound);
    defer a.free(lock);
    var payload: [journal.file_header_payload_v2]u8 = original[frame.header_size..journal.file_header_size].*;
    std.mem.writeInt(u32, payload[8..12], version, .little);
    const header = try frame.encode(a, .{ .kind = .catalog, .sequence = 0, .payload = payload[0..payload_len] }, payload.len);
    defer a.free(header);
    const incompatible = try std.mem.concat(a, u8, &.{ header, original[journal.file_header_size..] });
    defer a.free(incompatible);
    {
        const file = try dir.openFile(io, journal.file_name, .{ .mode = .read_write });
        defer file.close(io);
        try file.writePositionalAll(io, incompatible, 0);
        try file.setLength(io, incompatible.len);
        try file.sync(io);
    }
    var reopen = options;
    reopen.journal.create_if_missing = false;
    if (db.Database.open(a, io, tmp.dir, store, reopen)) |opened| {
        var owner = opened;
        owner.close();
        return error.TestUnexpectedResult;
    } else |err| try t.expectEqual(error.RecoveryRequired, err);
    {
        var wal = try journal.Journal.open(a, io, tmp.dir, store, reopen.journal);
        defer wal.close();
        try t.expectEqual(.required, std.meta.activeTag(wal.recovery));
        try t.expectEqual(.unsupported_file_version, wal.recovery.required.reason);
        try t.expectError(error.RecoveryRequired, wal.nextSequence());
        try t.expectEqual(null, wal.torn_tail_repaired);
    }
    for ([_][]const u8{ journal.file_name, store_limits.file_name, journal.lock_name }, [_][]const u8{ incompatible, limits, lock }) |name, bytes| {
        const current = try dir.readFileAlloc(io, name, a, bound);
        defer a.free(current);
        try t.expectEqualSlices(u8, bytes, current);
    }
    var entries = dir.iterate();
    var count: usize = 0;
    while (try entries.next(io)) |_| count += 1;
    try t.expectEqual(@as(usize, 3), count);
}

test "C056 retired WAL version is refused with store bytes intact" {
    try expectVersionRefusal(1, 16);
}

test "C056 future WAL version is refused with store bytes intact" {
    try expectVersionRefusal(journal.file_version_compact + 1, journal.file_header_payload_v2);
}
