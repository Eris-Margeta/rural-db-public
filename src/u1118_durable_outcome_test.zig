//! C0007: acknowledged mutations survive reopen; ambiguous writes fence the caller.
const std = @import("std");
const builtin = @import("builtin");
const abi = @import("grove_abi.zig").test_api;
const CasOp = @import("grove_abi.zig").CasOp;
const db = @import("engine/database.zig");
const intent = @import("engine/intent_codec.zig");
const state = @import("engine/state.zig");
const fault = @import("storage/grove_fault_io.zig");
const format = @import("storage/grove_format.zig");
const records = @import("storage/receipt_log.zig");
const Log = records.Format2(format);
const t = std.testing;
const a = t.allocator;
const io = t.io;
const Io = std.Io;

const local = "local";
const peer = "peer";
const kind = "event";
const at = "2026-11-18T00:00:00Z";
const body = "{\"units\":7}";
const unknown = 12;

const Cut = struct {
    point: format.FaultPoint,
    action: format.FaultAction,
    fired: bool = false,

    fn visit(raw: *anyopaque, point: format.FaultPoint, _: u64) format.FaultAction {
        const self: *Cut = @ptrCast(@alignCast(raw));
        if (self.fired or self.point != point) return .proceed;
        self.fired = true;
        return self.action;
    }

    fn hook(self: *Cut) format.FaultHook {
        return .{ .context = self, .visit = visit };
    }
};

const Failure = enum {
    write_error,
    short_write,
    fsync_error,
    rename_error,
    crash_before_fsync,
    crash_before_ack,
    ack_lost,
    publication_sync_error,
    success,

    fn crashes(self: Failure) bool {
        return self == .crash_before_fsync or self == .crash_before_ack;
    }

    fn appendCut(self: Failure, marked: bool) ?Cut {
        return switch (self) {
            .write_error => .{ .point = .frame_write, .action = .no_space },
            .short_write => .{ .point = .frame_write, .action = .short_write },
            .fsync_error => .{ .point = if (marked) .metadata_sync else .file_sync, .action = .sync_failure },
            .publication_sync_error => .{ .point = .publication_sync, .action = .sync_failure },
            .crash_before_fsync => .{ .point = .file_sync, .action = .crash },
            .crash_before_ack => .{ .point = .acknowledge, .action = .crash },
            else => null,
        };
    }

    fn casCut(self: Failure) ?Cut {
        return switch (self) {
            .write_error => .{ .point = .metadata_write, .action = .no_space },
            .short_write => .{ .point = .metadata_write, .action = .short_write },
            .fsync_error => .{ .point = .metadata_sync, .action = .sync_failure },
            .rename_error => .{ .point = .metadata_rename, .action = .rename_failure },
            .publication_sync_error => .{ .point = .publication_sync, .action = .sync_failure },
            .crash_before_fsync => .{ .point = .metadata_sync, .action = .crash },
            .crash_before_ack => .{ .point = .acknowledge, .action = .crash },
            else => null,
        };
    }
};

fn runCrash(comptime operation: anytype, args: anytype) !void {
    const linux = std.os.linux;
    const pid = linux.fork();
    try t.expectEqual(.SUCCESS, std.posix.errno(pid));
    if (pid == 0) {
        @call(.auto, operation, args) catch |err| {
            std.debug.print("crash child: {s}\n", .{@errorName(err)});
            linux.exit_group(91);
        };
        linux.exit_group(92); // the operation returned without hitting the cut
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
}

fn open(path: []const u8, marked: bool) !*abi.Handle {
    var handle: ?*abi.Handle = null;
    const rc = if (marked) abi.openV1(path.ptr, path.len, local, local.len, &handle) else abi.open(path.ptr, path.len, &handle);
    try t.expectEqual(@as(i32, 0), rc);
    return handle orelse error.TestUnexpectedResult;
}

fn expectUnknown(e: *abi.Handle) !void {
    var detail: [64]u8 = undefined;
    const len = abi.lastError(e, &detail, detail.len);
    try t.expectEqualStrings("AppendOutcomeUnknown", detail[0..@min(len, detail.len)]);
}

fn append(e: *abi.Handle, node: []const u8, payload: []const u8, out: *abi.Buffer) i32 {
    return abi.append(e, node.ptr, node.len, kind, kind.len, at, at.len, payload.ptr, payload.len, out);
}

fn bufferBytes(buf: abi.Buffer) []const u8 {
    return if (buf.ptr) |ptr| ptr[0..buf.len] else &.{};
}

fn read(e: *abi.Handle, node: []const u8, seq: u64) !abi.Buffer {
    var buf: abi.Buffer = .{};
    try t.expectEqual(@as(i32, 0), abi.read(e, node.ptr, node.len, seq, 20, &buf));
    return buf;
}

fn importExact(e: *abi.Handle, node: []const u8, bytes: []const u8, expected_head: u64) !void {
    var head: u64 = 0;
    try t.expectEqual(@as(i32, 0), abi.import(e, node.ptr, node.len, bytes.ptr, bytes.len, &head));
    try t.expectEqual(expected_head, head);
}

const LostAck = struct {
    fired: bool = false,

    fn visit(raw: *anyopaque, point: format.PublicationStep) !void {
        const self: *LostAck = @ptrCast(@alignCast(raw));
        if (point == .ack) {
            self.fired = true;
            return error.LostAcknowledgement;
        }
    }
};

fn appendAttempt(path: []const u8, marked: bool, node: []const u8, failure: Failure, expected: []const u8) !void {
    const e = try open(path, marked);
    defer abi.close(e);
    var cut = failure.appendCut(marked);
    var hook: format.FaultHook = undefined;
    if (cut) |*c| {
        hook = c.hook();
        if (e.durable) |*log| log.fault.attach(format, &hook) else e.log.fault.attach(format, &hook);
    }
    var lost_ack: LostAck = .{};
    if (failure == .ack_lost) e.durable.?.hook = .{ .context = &lost_ack, .visit = LostAck.visit };

    var sentinel: [1]u8 = .{0xa5};
    var out: abi.Buffer = .{ .ptr = &sentinel, .len = sentinel.len };
    const rc = append(e, node, body, &out);
    if (failure.crashes()) return error.MissedProcessCut;
    if (cut) |c| try t.expect(c.fired);
    if (failure == .ack_lost) try t.expect(lost_ack.fired);
    if (failure == .success) {
        try t.expectEqual(@as(i32, 0), rc);
        defer abi.free(out);
        try t.expectEqualSlices(u8, expected, bufferBytes(out));
    } else {
        try t.expectEqual(@as(i32, unknown), rc);
        try t.expectEqual(abi.Buffer{}, out);
        try expectUnknown(e);
        var head: u64 = 99;
        try t.expectEqual(@as(i32, unknown), abi.head(e, node.ptr, node.len, &head));
        try t.expectEqual(@as(u64, 0), head);
    }
}

fn appendCase(marked: bool, failure: Failure) !void {
    errdefer std.debug.print("append marked={} cut={s}\n", .{ marked, @tagName(failure) });
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var path_buf: [4096]u8 = undefined;
    const path = path_buf[0..try tmp.dir.realPath(io, &path_buf)];
    // Keep recovery's local audit on a different stream from the exact retry.
    const node = if (marked) peer else local;
    const expected = blk: {
        const e = try open(path, marked);
        defer abi.close(e);
        var seed: abi.Buffer = .{};
        try t.expectEqual(@as(i32, 0), append(e, node, "{}", &seed));
        defer abi.free(seed);
        const prev = (try records.decode(bufferBytes(seed))).receipt.hash;
        const hash = try records.v1.chainHash(a, node, 2, prev, kind, at, body);
        break :blk try records.encode(a, .{ .seq = 2, .prev = prev, .hash = hash, .kind = kind, .at = at, .body = body });
    };
    defer a.free(expected);

    if (failure.crashes()) {
        if (builtin.os.tag == .linux) try runCrash(appendAttempt, .{ path, marked, node, failure, expected });
    } else {
        try appendAttempt(path, marked, node, failure, expected);
    }
    {
        const e = try open(path, marked);
        defer abi.close(e);
        const first = try read(e, node, 2);
        defer abi.free(first);
        // SIGKILL leaves complete bytes in the host page cache. The marked
        // profile still requires a COMMIT slot; legacy seals its full suffix.
        const published = switch (failure) {
            .success, .fsync_error, .publication_sync_error, .crash_before_ack, .ack_lost => true,
            .crash_before_fsync => !marked,
            else => false,
        };
        try t.expectEqualSlices(u8, if (published) expected else &.{}, bufferBytes(first));
        try importExact(e, node, expected, 2);
        const publications = if (e.durable) |log| log.commit_replacements else 0;
        try importExact(e, node, expected, 2);
        if (e.durable) |log| try t.expectEqual(publications, log.commit_replacements);
    }
    const e = try open(path, marked);
    defer abi.close(e);
    const result = try read(e, node, 2);
    defer abi.free(result);
    try t.expectEqualSlices(u8, expected, bufferBytes(result));
    const decoded = try records.decode(bufferBytes(result));
    try t.expectEqual(result.len, decoded.consumed);
}

test "C0007 format-2 append and exact receipt retry" {
    for ([_]Failure{ .write_error, .short_write, .fsync_error, .publication_sync_error, .ack_lost, .crash_before_fsync, .crash_before_ack, .success }) |failure| {
        if (failure.crashes() and builtin.os.tag != .linux) continue;
        try appendCase(true, failure);
    }
}

test "C0007 legacy append and exact receipt retry" {
    for ([_]Failure{ .write_error, .short_write, .fsync_error, .crash_before_fsync, .crash_before_ack, .success }) |failure| {
        if (failure.crashes() and builtin.os.tag != .linux) continue;
        try appendCase(false, failure);
    }
}

const keys = [_][]const u8{ "view/first", "view/second" };
const values: [keys.len]records.Hash = .{ .{ 0x12, 0x20 } ++ [_]u8{17} ** 32, .{ 0x1e, 0x20 } ++ [_]u8{33} ** 32 };
const empty_hash: records.Hash = @splat(0);

fn cas(e: *abi.Handle, batch: bool, has: *i32, value: *records.Hash) !i32 {
    if (!batch) return abi.cas(e, keys[0].ptr, keys[0].len, null, &values[0], has, value);
    var ops: [keys.len]CasOp = undefined;
    for (&ops, keys, values) |*op, key, new| {
        op.* = .{ .key = key.ptr, .key_len = key.len, .has_expected = 0, .expected = empty_hash, .has_new = 1, .new = new };
    }
    var index: u64 = 99;
    const rc = abi.casAll(e, &ops, ops.len, &index, has, value);
    try t.expectEqual(@as(u64, 0), index);
    return rc;
}

fn casAttempt(path: []const u8, marked: bool, batch: bool, failure: Failure) !void {
    const e = try open(path, marked);
    defer abi.close(e);
    var cut = failure.casCut();
    var hook: format.FaultHook = undefined;
    if (cut) |*c| {
        hook = c.hook();
        if (e.durable) |*log| log.fault.attach(format, &hook) else e.log.fault.attach(format, &hook);
    }
    var has: i32 = 99;
    var value: records.Hash = @splat(0xa5);
    const rc = try cas(e, batch, &has, &value);
    if (failure.crashes()) return error.MissedProcessCut;
    if (cut) |c| try t.expect(c.fired);
    try t.expectEqual(@as(i32, switch (failure) {
        .success => 0,
        .write_error => 7,
        .short_write, .fsync_error => 8,
        .rename_error, .publication_sync_error => unknown,
        else => unreachable,
    }), rc);
    try t.expectEqual(@as(i32, 0), has);
    try t.expectEqual(empty_hash, value);
    if (rc == unknown) {
        try expectUnknown(e);
        try t.expectEqual(@as(i32, unknown), abi.get(e, keys[0].ptr, keys[0].len, &has, &value));
        try t.expectEqual(@as(i32, 0), has);
        try t.expectEqual(empty_hash, value);
    }
}

fn expectKeys(e: *abi.Handle, batch: bool, committed: bool) !void {
    for (keys, values, 0..) |key, new, i| {
        var found: i32 = 99;
        var value: records.Hash = @splat(0xa5);
        try t.expectEqual(@as(i32, 0), abi.get(e, key.ptr, key.len, &found, &value));
        const present = committed and (i == 0 or batch);
        try t.expectEqual(@as(i32, @intFromBool(present)), found);
        try t.expectEqual(if (present) new else empty_hash, value);
    }
}

fn casCase(marked: bool, batch: bool, failure: Failure) !void {
    try casCasePre(marked, batch, failure, false);
    if (failure != .rename_error and failure != .publication_sync_error) try casCasePre(marked, batch, failure, true);
}
fn casCasePre(marked: bool, batch: bool, failure: Failure, pre: bool) !void {
    errdefer std.debug.print("CAS marked={} batch={} pre={} cut={s}\n", .{ marked, batch, pre, @tagName(failure) });
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var path_buf: [4096]u8 = undefined;
    const path = path_buf[0..try tmp.dir.realPath(io, &path_buf)];
    {
        const e = try open(path, marked);
        defer abi.close(e);
        if (pre) {
            var h: i32 = 0;
            var v: records.Hash = undefined;
            const k: []const u8 = "view/zero";
            try t.expectEqual(@as(i32, 0), abi.cas(e, k.ptr, k.len, null, &values[1], &h, &v));
        }
    }

    if (failure.crashes()) {
        if (builtin.os.tag == .linux) try runCrash(casAttempt, .{ path, marked, batch, failure });
    } else {
        try casAttempt(path, marked, batch, failure);
    }

    const published = failure == .success or failure == .crash_before_ack or (pre and failure == .crash_before_fsync);
    {
        const e = try open(path, marked);
        defer abi.close(e);
        try expectKeys(e, batch, published);

        var has: i32 = 99;
        var value: records.Hash = @splat(0xa5);
        var never_write: Cut = .{ .point = .metadata_write, .action = .no_space };
        const hook = never_write.hook();
        if (published) {
            if (e.durable) |*log| log.fault.attach(format, &hook) else e.log.fault.attach(format, &hook);
        }
        try t.expectEqual(@as(i32, if (published) 6 else 0), try cas(e, batch, &has, &value));
        try t.expectEqual(@as(i32, @intFromBool(published)), has);
        try t.expectEqual(if (published) values[0] else empty_hash, value);
        try t.expect(!never_write.fired);
    }
    const e = try open(path, marked);
    defer abi.close(e);
    try expectKeys(e, batch, true);
    const logdir = try tmp.dir.openDir(io, "log", .{});
    defer logdir.close(io);
    var heads = try records.heads_journal.load(a, io, logdir);
    defer heads.deinit();
    try t.expectEqual(@as(u32, if (batch) keys.len else 1) + @intFromBool(pre), heads.keys.count());
    for (keys[0..if (batch) keys.len else 1], values[0..if (batch) values.len else 1]) |key, value| {
        try t.expectEqual(@as(?records.Hash, value), heads.keys.get(key));
    }
}

test "C0007 C ABI single and batched CAS publish one durable replacement" {
    for ([_]Failure{ .write_error, .short_write, .fsync_error, .rename_error, .publication_sync_error, .crash_before_fsync, .crash_before_ack, .success }) |failure| {
        if (failure.crashes() and builtin.os.tag != .linux) continue;
        try casCase(true, false, failure);
        try casCase(true, true, failure);
        try casCase(false, false, failure);
    }
}

fn databaseOptions(failure: Failure) db.Options {
    return .{
        .journal = .{
            .max_payload = 4096,
            .max_log_bytes = 32 * 1024,
            .segment_bytes = if (failure == .rename_error) 1 else null,
            .torn_tail = .repair_unacknowledged,
        },
        .state = .{ .max_receipts = 1024 },
        .checkpoint_temp_cleanup_on_open = false,
    };
}

fn walRequest(owner: *db.Database, head: u64, id: u8, mutation: *const [1]state.Mutation) !state.Request {
    return commandRequest(try owner.status(), id, .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = mutation } });
}

fn commandRequest(status: db.Status, id: u8, command: state.Command) state.Request {
    return .{
        .receipt_epoch = status.receipt_epoch,
        .context = status.context,
        .request_id = @splat(id),
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    };
}

fn walAttempt(op_io: Io, parent: Io.Dir, request: state.Request, failure: Failure) !?state.Receipt {
    var owner = try db.Database.open(a, op_io, parent, "wal", databaseOptions(failure));
    defer owner.close();
    var cut = if (failure == .rename_error) failure.casCut() else failure.appendCut(false);
    var hook: format.FaultHook = undefined;
    if (cut) |*c| {
        hook = c.hook();
        owner.backend.wal.journal.fault.attach(format, &hook);
    }
    const attempt = owner.transact(owner.store_id, request);
    if (failure.crashes()) return error.MissedProcessCut;
    if (cut) |c| try t.expect(c.fired);
    if (failure == .success) {
        const result = try attempt;
        try t.expect(!result.replayed);
        return result.receipt;
    }
    try t.expectError(error.AppendOutcomeUnknown, attempt);
    const status = try owner.status();
    try t.expect(status.recovery_required);
    try t.expectEqual(@as(u64, 1), status.sequence);
    try t.expectEqual(@as(usize, 1), status.receipts);
    try t.expectError(error.RecoveryRequired, owner.transact(owner.store_id, request));
    return null;
}

fn walChild(parent: Io.Dir, request: state.Request, failure: Failure) !void {
    var threaded: Io.Threaded = .init_single_threaded;
    _ = try walAttempt(threaded.io(), parent, request, failure);
}

fn walCase(failure: Failure) !void {
    errdefer std.debug.print("journal cut={s}\n", .{@tagName(failure)});
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const seed = [1]state.Mutation{.{ .put = .{ .key = "wal-intent", .value = "prior" } }};
    const change = [1]state.Mutation{.{ .put = .{ .key = "wal-intent", .value = "durable" } }};
    const request = blk: {
        var owner = try db.Database.open(a, io, tmp.dir, "wal", databaseOptions(failure));
        defer owner.close();
        _ = try owner.transact(owner.store_id, try walRequest(&owner, 0, 1, &seed));
        break :blk try walRequest(&owner, 1, 2, &change);
    };

    const acknowledged = if (failure.crashes()) blk: {
        if (builtin.os.tag == .linux) try runCrash(walChild, .{ tmp.dir, request, failure });
        break :blk null;
    } else try walAttempt(io, tmp.dir, request, failure);
    const published = switch (failure) {
        .success, .fsync_error, .crash_before_fsync, .crash_before_ack => true,
        else => false,
    };

    const expected = blk: {
        var owner = try db.Database.open(a, io, tmp.dir, "wal", databaseOptions(failure));
        defer owner.close();
        const status = try owner.status();
        const recovered = try owner.receipt(owner.store_id, request.receipt_epoch, request.request_id, status.context);
        try t.expectEqual(published, recovered != null);
        if (acknowledged) |receipt| try t.expectEqualDeep(receipt, recovered.?);
        const result = try owner.transact(owner.store_id, request);
        try t.expectEqual(published, result.replayed);
        if (recovered) |receipt| try t.expectEqualDeep(receipt, result.receipt);
        const retry = try owner.transact(owner.store_id, request);
        try t.expect(retry.replayed);
        try t.expectEqualDeep(result.receipt, retry.receipt);
        break :blk result.receipt;
    };

    var owner = try db.Database.open(a, io, tmp.dir, "wal", databaseOptions(failure));
    defer owner.close();
    const status = try owner.status();
    try t.expectEqual(@as(u64, 2), status.sequence);
    try t.expectEqual(@as(usize, 2), status.receipts);
    try t.expectEqualDeep(@as(?state.Receipt, expected), try owner.receipt(owner.store_id, request.receipt_epoch, request.request_id, status.context));
    var log = try owner.captureLog();
    defer log.deinit();
    _ = (try log.next()) orelse return error.TestUnexpectedResult;
    const frame = (try log.next()) orelse return error.TestUnexpectedResult;
    try t.expectEqual(.transaction, frame.kind);
    try t.expectEqual(@as(u64, 2), frame.sequence);
    const limits: intent.Limits = .{ .max_encoded_bytes = 4096, .max_mutations = 4, .max_key_bytes = 256, .max_value_bytes = 4096 };
    const bytes = try intent.encode(a, request, limits);
    defer a.free(bytes);
    try t.expectEqualSlices(u8, bytes, frame.payload);
    try t.expectEqual(null, try log.next());
}

test "C0007 journal transactions retry to one durable exact intent" {
    for ([_]Failure{ .write_error, .short_write, .fsync_error, .rename_error, .crash_before_fsync, .crash_before_ack, .success }) |failure| {
        if (failure.crashes() and builtin.os.tag != .linux) continue;
        try walCase(failure);
    }
}

const branch_key = "intent\n\x1b\"";
const BranchRoot = struct {
    branch: state.BranchId,
    head: u64,
    value: [4]u8,

    fn readRoot(snapshot: *const state.Snapshot) !BranchRoot {
        // Each fixture root consists of exactly this one entry.
        try t.expectEqual(@as(usize, 1), snapshot.count());
        const value = snapshot.get(branch_key) orelse return error.MissingBranchKey;
        try t.expectEqual(@as(usize, 4), value.len);
        return .{ .branch = snapshot.branch_id, .head = snapshot.head, .value = value[0..4].* };
    }
};

const BranchOutcome = struct {
    store_id: [16]u8,
    context: state.Context,
    sequence: u64,
    receipts: usize,
    source: BranchRoot,
    sibling: BranchRoot,
    receipt: ?state.Receipt,

    fn observe(owner: *db.Database, request: state.Request) !BranchOutcome {
        const status = try owner.status();
        try t.expect(!status.recovery_required);
        var pair = try owner.snapshotPair(1, 2, status.context);
        defer pair.deinit();
        return .{
            .store_id = status.store_id,
            .context = status.context,
            .sequence = status.sequence,
            .receipts = status.receipts,
            .source = try BranchRoot.readRoot(&pair.first),
            .sibling = try BranchRoot.readRoot(&pair.second),
            .receipt = try owner.receipt(status.store_id, request.receipt_epoch, request.request_id, status.context),
        };
    }

    fn expectCommit(self: *BranchOutcome, request: state.Request) void {
        self.sequence += 1;
        self.receipts += 1;
        self.source.head = self.sequence;
        self.source.value = "done".*;
        self.receipt = .{
            .receipt_epoch = request.receipt_epoch,
            .sequence = self.sequence,
            .branch_id = self.source.branch,
            .head = self.sequence,
            .kind = .batch,
            .request_id = request.request_id,
            .request_hash = request.request_hash,
        };
    }
};

const JournalCut = enum { frame_write, file_sync, frame_allocation };

fn refuseNextAllocation(raw: *anyopaque) void {
    const failing: *t.FailingAllocator = @ptrCast(@alignCast(raw));
    failing.fail_index = failing.alloc_index;
}

fn branchCutCase(schedule: JournalCut) !void {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const options = databaseOptions(.success);
    const change = [1]state.Mutation{.{ .put = .{ .key = branch_key, .value = "done" } }};
    var request: state.Request = undefined;
    var expected: BranchOutcome = undefined;
    const failure = attempt: {
        var failing = t.FailingAllocator.init(a, .{});
        var owner = try db.Database.open(failing.allocator(), io, tmp.dir, "wal", options);
        defer owner.close();
        const seed = try walRequest(&owner, 0, 1, &.{.{ .create = .{ .key = branch_key, .value = "seed" } }});
        _ = try owner.transact(owner.store_id, seed);
        const fork = commandRequest(try owner.status(), 2, .{ .fork = .{
            .source_branch_id = 1,
            .target_branch_id = 2,
            .expected_source_head = 1,
        } });
        _ = try owner.transact(owner.store_id, fork);
        const sibling = commandRequest(try owner.status(), 3, .{ .batch = .{
            .branch_id = 2,
            .expected_head = 2,
            .mutations = &.{.{ .put = .{ .key = branch_key, .value = "peer" } }},
        } });
        _ = try owner.transact(owner.store_id, sibling);
        request = try walRequest(&owner, 1, 4, &change);
        expected = try BranchOutcome.observe(&owner, request);
        try t.expectEqualDeep(BranchRoot{ .branch = 1, .head = 1, .value = "seed".* }, expected.source);
        try t.expectEqualDeep(BranchRoot{ .branch = 2, .head = 3, .value = "peer".* }, expected.sibling);
        try t.expectEqual(null, expected.receipt);

        var cut: Cut = switch (schedule) {
            .file_sync => Failure.fsync_error.appendCut(false).?,
            .frame_write, .frame_allocation => Failure.write_error.appendCut(false).?,
        };
        const hook = cut.hook();
        owner.backend.wal.journal.fault.attach(format, &hook);
        // With rolling disabled, the first allocation after this hook encodes the WAL frame.
        const before_append: ?db.BeforeAppendHook = if (schedule == .frame_allocation)
            .{ .context = &failing, .run = refuseNextAllocation }
        else
            null;
        const err = if (owner.transactWithHook(owner.store_id, request, before_append)) |_| return error.MissedJournalCut else |err| err;
        const allocation = schedule == .frame_allocation;
        try t.expectEqual(if (allocation) error.OutOfMemory else error.AppendOutcomeUnknown, err);
        try t.expectEqual(allocation, failing.has_induced_failure);
        try t.expectEqual(!allocation, cut.fired);
        try t.expectEqual(!allocation, (try owner.status()).recovery_required);
        break :attempt err;
    };

    var renewed = request;
    const recovered, const replayed = recovery: {
        var owner = try db.Database.open(a, io, tmp.dir, "wal", options);
        defer owner.close();
        const observed = try BranchOutcome.observe(&owner, request);
        if (schedule == .file_sync) expected.expectCommit(request);
        try t.expectEqualDeep(expected, observed);

        const advance = commandRequest(try owner.status(), 5, .{ .advance_versions = .{
            .authorization_epoch = request.context.authorization_epoch + 1,
            .catalog_version = request.context.catalog_version,
        } });
        _ = try owner.transact(expected.store_id, advance);
        expected.context.authorization_epoch += 1;
        expected.sequence += 1;
        expected.receipts += 1;
        renewed.context = (try owner.status()).context;
        const result = try owner.transact(expected.store_id, renewed);
        try t.expectEqual(observed.receipt != null, result.replayed);
        if (observed.receipt == null) expected.expectCommit(renewed);
        try t.expectEqualDeep(expected.receipt.?, result.receipt);
        const repeat = try owner.transact(expected.store_id, renewed);
        try t.expect(repeat.replayed);
        try t.expectEqualDeep(result.receipt, repeat.receipt);
        try t.expectEqualDeep(expected, try BranchOutcome.observe(&owner, renewed));

        try t.expectError(error.AuthorizationEpochMismatch, owner.receipt(expected.store_id, request.receipt_epoch, request.request_id, request.context));
        try t.expectError(error.AuthorizationEpochMismatch, owner.transact(expected.store_id, request));
        try t.expectEqualDeep(expected, try BranchOutcome.observe(&owner, renewed));
        break :recovery .{ observed.receipt != null, result.replayed };
    };

    var reopened = try db.Database.open(a, io, tmp.dir, "wal", options);
    defer reopened.close();
    const final = try BranchOutcome.observe(&reopened, renewed);
    try t.expectEqualDeep(expected, final);
    var log = try reopened.captureLog();
    defer log.deinit();
    const bytes = try intent.encode(a, if (recovered) request else renewed, .{
        .max_encoded_bytes = 4096,
        .max_mutations = 4,
        .max_key_bytes = 256,
        .max_value_bytes = 4096,
    });
    defer a.free(bytes);
    for (1..final.sequence + 1) |sequence| {
        const frame = (try log.next()) orelse return error.MissingJournalFrame;
        try t.expectEqual(sequence, frame.sequence);
        if (frame.sequence == final.receipt.?.sequence) {
            try t.expectEqual(.transaction, frame.kind);
            try t.expect(std.mem.eql(u8, bytes, frame.payload));
        }
    }
    try t.expectEqual(null, try log.next());
    var buffer: [256]u8 = undefined;
    const report = try std.fmt.bufPrint(&buffer, "journal cut={s} error={s} key=\"{f}\" " ++
        "recovered_receipt={} retry_replayed={} source_head={d} sibling_head={d} stale=AuthorizationEpochMismatch", .{
        @tagName(schedule), @errorName(failure), std.zig.fmtString(branch_key),
        recovered,          replayed,            final.source.head,
        final.sibling.head,
    });
    // Exercise the emitted report with a key containing newline, ESC and a quote.
    try t.expect(std.mem.indexOf(u8, report, "key=\"intent\\n\\x1b\\\"\" ") != null);
    std.debug.print("{s}\n", .{report});
}

test "C0007 C1453 two roots and receipt authority at frame write refusal" {
    try branchCutCase(.frame_write);
}

test "C0007 C1453 two roots and receipt authority at uncertain file sync" {
    try branchCutCase(.file_sync);
}

test "C0007 C1453 two roots and receipt authority at frame allocation refusal" {
    try branchCutCase(.frame_allocation);
}

const ReopenSync = struct {
    threadlocal var active: ?*ReopenSync = null;

    inode: Io.File.INode,
    faults: fault.State = .{},

    fn sync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        const self = active.?;
        const stat = file.stat(io) catch return error.InputOutput;
        if (stat.inode == self.inode) return fault.sync(fault.link(&self.faults), io, file, .file_sync);
        return io.vtable.fileSync(userdata, file);
    }
};

test "C0007 reopen seals the selected COMMIT slot and CAS directory before serving" {
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var path_buf: [4096]u8 = undefined;
    const path = path_buf[0..try tmp.dir.realPath(io, &path_buf)];
    const identity: format.Format = blk: {
        const e = try open(path, true);
        defer abi.close(e);
        break :blk .{ .store_id = e.durable.?.identity.store_id, .node = local };
    };
    try appendAttempt(path, true, local, .fsync_error, &.{});
    try casAttempt(path, true, false, .success);

    const lock = try tmp.dir.openFile(io, "LOCK", .{ .mode = .read_write });
    defer lock.close(io);
    try lock.lock(io, .exclusive);
    for ([_][]const u8{ "log/local/COMMIT.B", "log/local", "log", "log/heads.journal" }) |target| {
        const stat = try tmp.dir.statFile(io, target, .{});
        errdefer std.debug.print("V09 target={s}\n", .{target});
        var interrupted: ReopenSync = .{ .inode = stat.inode };
        var cut: Cut = .{ .point = .file_sync, .action = .sync_failure };
        const hook = cut.hook();
        interrupted.faults.attach(format, &hook);
        var vtable = io.vtable.*;
        vtable.fileSync = ReopenSync.sync;
        ReopenSync.active = &interrupted;
        defer ReopenSync.active = null;
        try t.expectError(error.InputOutput, Log.open(a, .{ .userdata = io.userdata, .vtable = &vtable }, tmp.dir, identity, .{}));
        try t.expect(cut.fired);
    }
    var reopened = try Log.open(a, io, tmp.dir, identity, .{});
    defer reopened.close();
    const result = try reopened.read(a, local, 1, 2);
    defer records.freeReceipts(a, result);
    try t.expectEqual(@as(usize, 1), result.len);
    try t.expectEqualStrings(body, result[0].body);
    try t.expectEqual(@as(?records.Hash, values[0]), try reopened.getKey(keys[0]));
}

/// Watches one inode under a fault-free `Io`: which bytes an open writes to it, how often it syncs
/// it after the last write, and refuses either call on demand.
const JournalWatch = struct {
    threadlocal var active: ?*JournalWatch = null;

    inode: Io.File.INode,
    refuse: enum { nothing, write, sync } = .nothing,
    refused: bool = false,
    written_end: u64 = 0,
    writes: usize = 0,
    syncs_after_write: usize = 0,
    syncs: usize = 0,

    fn watched(self: *JournalWatch, file: Io.File) bool {
        const stat = file.stat(io) catch return false;
        return stat.inode == self.inode;
    }
    fn write(userdata: ?*anyopaque, file: Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) Io.File.WritePositionalError!usize {
        const self = active.?;
        const mine = self.watched(file);
        if (mine and self.refuse == .write) {
            self.refused = true;
            return error.InputOutput;
        }
        const n = try io.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
        if (mine) {
            // One write or a gapless ascending series from byte 0.
            if (offset != self.written_end) return error.InputOutput;
            self.written_end += n;
            self.writes += 1;
            self.syncs_after_write = 0;
        }
        return n;
    }
    fn sync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        const self = active.?;
        const mine = self.watched(file);
        if (mine and self.refuse == .sync) {
            self.refused = true;
            return error.InputOutput;
        }
        try io.vtable.fileSync(userdata, file);
        if (mine) {
            self.syncs += 1;
            self.syncs_after_write += 1;
        }
    }
    fn vtable() Io.VTable {
        var table = io.vtable.*;
        table.fileWritePositional = write;
        table.fileSync = sync;
        return table;
    }
};

/// K1: the writer died between the append of a journal record
/// and its fsync. The reopen must write the replayed bytes back (after a failed fsync a second fsync
/// alone proves nothing, H-02) and sync them before it serves; an error of either refuses the open.
fn journalSealCase(marked: bool) !void {
    errdefer std.debug.print("K1 marked={}\n", .{marked});
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var path_buf: [4096]u8 = undefined;
    const path = path_buf[0..try tmp.dir.realPath(io, &path_buf)];
    const store_id: [16]u8 = blk: {
        const e = try open(path, marked);
        defer abi.close(e);
        var has: i32 = 0;
        var value: records.Hash = undefined;
        const first: []const u8 = "view/zero";
        try t.expectEqual(@as(i32, 0), abi.cas(e, first.ptr, first.len, null, &values[1], &has, &value));
        break :blk if (e.durable) |log| log.identity.store_id else @splat(0);
    };
    const identity: format.Format = .{ .store_id = store_id, .node = local };
    try runCrash(casAttempt, .{ path, marked, false, Failure.crash_before_fsync });

    const name = "log/heads.journal";
    const before = try tmp.dir.readFileAlloc(io, name, a, .limited(1 << 21));
    defer a.free(before);
    const stat = try tmp.dir.statFile(io, name, .{});
    var table = JournalWatch.vtable();
    const watched: Io = .{ .userdata = io.userdata, .vtable = &table };
    defer JournalWatch.active = null;

    var refuse_sync: JournalWatch = .{ .inode = stat.inode, .refuse = .sync };
    var refuse_write: JournalWatch = .{ .inode = stat.inode, .refuse = .write };
    for ([_]*JournalWatch{ &refuse_sync, &refuse_write }) |watch| {
        JournalWatch.active = watch;
        if (marked) {
            try t.expectError(error.InputOutput, Log.open(a, watched, tmp.dir, identity, .{}));
        } else try t.expectError(error.InputOutput, records.ReceiptLog.open(a, watched, tmp.dir, "log", .{}));
        try t.expect(watch.refused);
    }

    var seal: JournalWatch = .{ .inode = stat.inode };
    JournalWatch.active = &seal;
    if (marked) {
        var log = try Log.open(a, watched, tmp.dir, identity, .{});
        defer log.close();
        try t.expectEqual(@as(?records.Hash, values[0]), try log.getKey(keys[0]));
    } else {
        var log = try records.ReceiptLog.open(a, watched, tmp.dir, "log", .{});
        defer log.close();
        try t.expectEqual(@as(?records.Hash, values[0]), try log.getKey(keys[0]));
    }
    try t.expectEqual(@as(u64, before.len), seal.written_end);
    try t.expectEqual(@as(usize, 1), seal.syncs_after_write);

    // Handles that never serve a write leave the file alone.
    var untouched: JournalWatch = .{ .inode = stat.inode };
    JournalWatch.active = &untouched;
    if (marked) {
        var view = try Log.openReadOnly(a, watched, tmp.dir, identity);
        defer view.close();
    } else {
        var log = try records.ReceiptLog.open(a, watched, tmp.dir, "log", .{ .sync = false });
        defer log.close();
    }
    try t.expectEqual(@as(usize, 0), untouched.writes + untouched.syncs);
    const after = try tmp.dir.readFileAlloc(io, name, a, .limited(1 << 21));
    defer a.free(after);
    try t.expectEqualSlices(u8, before, after);

    // A journal without records is sealed too: its length can be an unwound append that was
    // never synced. A torn tail is neither rewritten nor served.
    const header = records.heads_journal.header_bytes;
    for ([_]usize{ header, before.len - 1 }) |length| {
        {
            const file = try tmp.dir.openFile(io, name, .{ .mode = .read_write });
            defer file.close(io);
            try file.setLength(io, length);
        }
        var short: JournalWatch = .{ .inode = stat.inode };
        JournalWatch.active = &short;
        var end: u64 = 0;
        if (marked) {
            var log = try Log.open(a, watched, tmp.dir, identity, .{});
            defer log.close();
            try t.expectEqual(@as(?records.Hash, null), try log.getKey(keys[0]));
            end = log.base.journal_end;
        } else {
            var log = try records.ReceiptLog.open(a, watched, tmp.dir, "log", .{});
            defer log.close();
            try t.expectEqual(@as(?records.Hash, null), try log.getKey(keys[0]));
            end = log.journal_end;
        }
        try t.expectEqual(end, short.written_end);
        try t.expectEqual(@as(usize, 1), short.syncs_after_write);
        try t.expectEqual(@as(u64, length), (try tmp.dir.statFile(io, name, .{})).size);
        // Restore the whole journal for the next length.
        const file = try tmp.dir.openFile(io, name, .{ .mode = .read_write });
        defer file.close(io);
        try file.writePositionalAll(io, before, 0);
    }
}

test "C0007 K1 reopen writes back and syncs the replayed heads journal before serving" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    try journalSealCase(true);
    try journalSealCase(false);
}

/// K2: a receipt append is cut on a store that already has a key journal (every store after its
/// first CAS), with the journal at rest, with a journal record the same crash left unsynced, and
/// with the staging file of a cut journal start. Recovery must open the store and keep the key.
fn journalBesideTailCase(unsynced: bool, staging: bool) !void {
    errdefer std.debug.print("K2 unsynced={} staging={}\n", .{ unsynced, staging });
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var path_buf: [4096]u8 = undefined;
    const path = path_buf[0..try tmp.dir.realPath(io, &path_buf)];
    const zero: []const u8 = "view/zero";
    {
        const e = try open(path, true);
        defer abi.close(e);
        var seed: abi.Buffer = .{};
        try t.expectEqual(@as(i32, 0), append(e, local, "{}", &seed));
        abi.free(seed);
        var has: i32 = 0;
        var value: records.Hash = undefined;
        try t.expectEqual(@as(i32, 0), abi.cas(e, zero.ptr, zero.len, null, &values[1], &has, &value));
    }
    if (staging) try tmp.dir.writeFile(io, .{ .sub_path = "log/" ++ records.heads_journal.journal_tmp_name, .data = "RHJRNL01" });
    try runCrash(appendAttempt, .{ path, true, local, Failure.crash_before_fsync, @as([]const u8, &.{}) });
    if (unsynced) {
        // The record of a key change whose writer died before the fsync, beside the receipt tail.
        const logdir = try tmp.dir.openDir(io, "log", .{});
        defer logdir.close(io);
        const file = try logdir.openFile(io, records.heads_journal.journal_name, .{ .mode = .read_write });
        defer file.close(io);
        const ops = [_]records.heads_journal.Op{.{ .key = keys[0], .new = values[0] }};
        var record: [256]u8 = undefined;
        const len = records.heads_journal.recordLen(&ops);
        records.heads_journal.encodeRecord(record[0..len], 2, &ops);
        try file.writePositionalAll(io, record[0..len], (try file.stat(io)).size);
    }
    for (0..2) |_| {
        const e = try open(path, true);
        defer abi.close(e);
        try expectKeys(e, false, unsynced);
        var found: i32 = 0;
        var value: records.Hash = undefined;
        try t.expectEqual(@as(i32, 0), abi.get(e, zero.ptr, zero.len, &found, &value));
        try t.expectEqual(@as(i32, 1), found);
        try t.expectEqual(values[1], value);
        const after_cut = try read(e, local, 2);
        defer abi.free(after_cut);
        try t.expectEqualStrings("torn_tail", (try records.decode(bufferBytes(after_cut))).receipt.kind);
    }
}

test "C0007 K2 a key journal cannot block receipt-tail recovery" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    try journalBesideTailCase(false, false);
    try journalBesideTailCase(true, false);
    try journalBesideTailCase(false, true);
}

test "C0007 an unpublished CAS staging file cannot block receipt-tail recovery" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = t.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    var path_buf: [4096]u8 = undefined;
    const path = path_buf[0..try tmp.dir.realPath(io, &path_buf)];
    {
        const e = try open(path, true);
        defer abi.close(e);
        var seed: abi.Buffer = .{};
        try t.expectEqual(@as(i32, 0), append(e, local, "{}", &seed));
        abi.free(seed);
    }
    try runCrash(casAttempt, .{ path, true, false, Failure.crash_before_fsync });
    try runCrash(appendAttempt, .{ path, true, local, Failure.crash_before_fsync, @as([]const u8, &.{}) });
    {
        const e = try open(path, true);
        defer abi.close(e);
        try expectKeys(e, false, false);
        const after_cut = try read(e, local, 2);
        defer abi.free(after_cut);
        const audit = try records.decode(bufferBytes(after_cut));
        try t.expectEqualStrings("torn_tail", audit.receipt.kind);
        try t.expectEqual(after_cut.len, audit.consumed);
        var retried: abi.Buffer = .{};
        try t.expectEqual(@as(i32, 0), append(e, local, body, &retried));
        defer abi.free(retried);
        const event = try records.decode(bufferBytes(retried));
        try t.expectEqual(@as(u64, 3), event.receipt.seq);
        try t.expectEqual(audit.receipt.hash, event.receipt.prev);
    }
    const e = try open(path, true);
    defer abi.close(e);
    const result = try read(e, local, 3);
    defer abi.free(result);
    const event = try records.decode(bufferBytes(result));
    try t.expectEqualStrings(body, event.receipt.body);
    try t.expectEqual(result.len, event.consumed);
}
