const std = @import("std");
const rural = @import("rural");
const Database = rural.database.Database;
const SnapshotPair = rural.database.SnapshotPair;
const state = rural.state_engine;
const group = rural.database.commit_group;
const Io = std.Io;

const options: rural.database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };
const context: state.Context = .{ .authorization_epoch = 1, .catalog_version = 1 };

fn transact(db: *Database, id: u8, command: state.Command) !void {
    _ = try db.transact(db.store_id, .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = context, .request_id = .{id} ** 16,
        .request_hash = state.Engine.hashCommand(command), .logical_request_hash = .{id} ** 32,
        .command = command });
}

fn put(db: *Database, id: u8, branch: u64, head: u64, value: []const u8) !void {
    try transact(db, id, .{ .batch = .{ .branch_id = branch, .expected_head = head,
        .mutations = &.{.{ .put = .{ .key = "record", .value = value } }} } });
}

fn fork(db: *Database) !void {
    try transact(db, 2, .{ .fork = .{ .source_branch_id = 1, .target_branch_id = 2, .expected_source_head = 1 } });
}

test "paired snapshots share publication and retain independent roots across writes and close" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "pair", options);
    defer db.close();
    try put(&db, 1, 1, 0, "base");
    try fork(&db);
    var pair = try db.snapshotPair(1, 2, context);
    defer pair.deinit();
    try std.testing.expectEqual(@as(u64, 2), pair.first.observed_sequence);
    try std.testing.expectEqual(pair.first.observed_sequence, pair.second.observed_sequence);
    try std.testing.expectEqualStrings("base", pair.first.get("record").?);
    try std.testing.expectEqualStrings("base", pair.second.get("record").?);
    var same = try db.snapshotPair(1, 1, context);
    same.deinit();
    try put(&db, 3, 1, 1, "main-new");
    try put(&db, 4, 2, 2, "child-new");
    db.close();
    try std.testing.expectEqualStrings("base", pair.first.get("record").?);
    try std.testing.expectEqualStrings("base", pair.second.get("record").?);
    try std.testing.expectError(error.Closed, db.snapshotPair(1, 2, context));
}

test "paired snapshot failures release first owner and preserve lookup semantics" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "pair", options);
    defer db.close();
    try put(&db, 1, 1, 0, "base");
    try fork(&db);
    try std.testing.expectError(error.UnknownBranch, db.snapshotPair(1, 99, context));
    try std.testing.expectError(error.UnknownBranch, db.snapshotPair(99, 1, context));
    try std.testing.expectError(error.AuthorizationEpochMismatch, db.snapshotPair(1, 2, .{
        .authorization_epoch = 2, .catalog_version = 1,
    }));
    try std.testing.expectError(error.CatalogVersionMismatch, db.snapshotPair(1, 2, .{
        .authorization_epoch = 1, .catalog_version = 2,
    }));
    try transact(&db, 3, .{ .drop = .{ .branch_id = 2, .expected_head = 2 } });
    try std.testing.expectError(error.BranchDeleted, db.snapshotPair(1, 2, context));
    try std.testing.expectError(error.BranchDeleted, db.snapshotPair(2, 1, context));
    var main = try db.snapshotPair(1, 1, context);
    defer main.deinit();
    try std.testing.expectEqual(@as(u64, 3), main.first.observed_sequence);
}

test "paired snapshot acquisition makes no allocator calls" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var db = try Database.open(failing.allocator(), std.testing.io, tmp.dir, "pair", options);
    defer db.close();
    try put(&db, 1, 1, 0, "base");
    try fork(&db);
    const before = failing.alloc_index;
    failing.fail_index = before;
    var pair = try db.snapshotPair(1, 2, context);
    pair.deinit();
    try std.testing.expectEqual(before, failing.alloc_index);
}

const SyncBarrier = struct {
    var active: ?*SyncBarrier = null;
    target: Io.File.Handle,
    entered: std.atomic.Value(bool) = .init(false),
    release: std.atomic.Value(bool) = .init(false),

    fn sync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        try std.testing.io.vtable.fileSync(userdata, file);
        const self = active orelse return;
        if (file.handle != self.target) return;
        self.entered.store(true, .release);
        for (0..5000) |_| {
            if (self.release.load(.acquire)) return;
            Io.sleep(std.testing.io, .fromMilliseconds(1), .awake) catch return error.InputOutput;
        }
        return error.InputOutput;
    }

    fn wait(self: *SyncBarrier) !void {
        for (0..5000) |_| {
            if (self.entered.load(.acquire)) return;
            try Io.sleep(std.testing.io, .fromMilliseconds(1), .awake);
        }
        return error.TestBarrierTimeout;
    }
};

const Change = struct { id: u8, branch: u64 };
fn prepareChange(ctx: ?*anyopaque, allocator: std.mem.Allocator, engine: *const state.Engine, payload: []const u8) anyerror!group.Decision {
    const change: *const Change = @ptrCast(@alignCast(ctx.?));
    const mutations = try allocator.alloc(state.Mutation, 1);
    mutations[0] = .{ .put = .{ .key = "record", .value = payload } };
    const command: state.Command = .{ .batch = .{ .branch_id = change.branch,
        .expected_head = try engine.branchHead(change.branch), .mutations = mutations } };
    return .{ .request = .{ .receipt_epoch = engine.receipt_epochs.active, .context = engine.currentContext(), .request_id = .{change.id} ** 16,
        .request_hash = state.Engine.hashCommand(command), .logical_request_hash = .{change.id} ** 32,
        .command = command } };
}

const GroupWriter = struct {
    db: *Database,
    changes: *[2]Change,
    failure: ?anyerror = null,

    fn run(self: *GroupWriter) void {
        const members = [_]group.Member{
            .{ .payload = "new-main", .context = &self.changes[0], .prepare = prepareChange },
            .{ .payload = "new-child", .context = &self.changes[1], .prepare = prepareChange },
        };
        var result = self.db.transactGroup(self.db.store_id, &members) catch |err| {
            self.failure = err;
            return;
        };
        defer result.deinit();
        if (result.stats.accepted != 2) self.failure = error.GroupNotAccepted;
    }
};

test "paired snapshots see both old roots during group sync and both new roots after publication" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = SyncBarrier.sync;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(std.testing.allocator, io, tmp.dir, "pair", options);
    defer db.close();
    try put(&db, 1, 1, 0, "old");
    try fork(&db);
    var barrier: SyncBarrier = .{ .target = db.backend.wal.journal.file.handle };
    SyncBarrier.active = &barrier;
    defer SyncBarrier.active = null;
    var changes = [_]Change{ .{ .id = 3, .branch = 1 }, .{ .id = 4, .branch = 2 } };
    var writer: GroupWriter = .{ .db = &db, .changes = &changes };
    const thread = try std.Thread.spawn(.{}, GroupWriter.run, .{&writer});
    var joined = false;
    defer if (!joined) {
        barrier.release.store(true, .release);
        thread.join();
    };
    try barrier.wait();
    var old = try db.snapshotPair(1, 2, context);
    defer old.deinit();
    try std.testing.expectEqual(@as(u64, 2), old.first.observed_sequence);
    try std.testing.expectEqual(old.first.observed_sequence, old.second.observed_sequence);
    try std.testing.expectEqualStrings("old", old.first.get("record").?);
    try std.testing.expectEqualStrings("old", old.second.get("record").?);
    barrier.release.store(true, .release);
    thread.join();
    joined = true;
    if (writer.failure) |err| return err;
    var current = try db.snapshotPair(1, 2, context);
    defer current.deinit();
    try std.testing.expectEqual(@as(u64, 4), current.first.observed_sequence);
    try std.testing.expectEqual(current.first.observed_sequence, current.second.observed_sequence);
    try std.testing.expectEqualStrings("new-main", current.first.get("record").?);
    try std.testing.expectEqualStrings("new-child", current.second.get("record").?);
    try std.testing.expectEqualStrings("old", old.first.get("record").?);
    try std.testing.expectEqualStrings("old", old.second.get("record").?);
}

const History = rural.database.CapturedBranchHistory;
const ProbeFn = ?*const fn ([]const state.BranchInfo, state.BranchId, state.BranchId) anyerror!void;

fn openNamed(parent: Io.Dir, io: Io, name: []const u8) !Database {
    return Database.open(std.testing.allocator, io, parent, name, options);
}

fn seed(db: *Database) !void {
    try put(db, 1, 1, 0, "base");
    try fork(db);
}

fn historyRequest(source_id: u64, source_head: u64, target_id: u64, target_head: u64, max_branches: usize, max_log_bytes: u64, probe: ProbeFn) rural.database.BranchHistoryRequest {
    return .{
        .context = context,
        .source = .{ .id = source_id, .head = source_head },
        .target = .{ .id = target_id, .head = target_head },
        .max_branches = max_branches,
        .max_log_bytes = max_log_bytes,
        .validate_inventory = probe,
    };
}

fn historyOf(source_id: u64, source_head: u64, target_id: u64, target_head: u64) rural.database.BranchHistoryRequest {
    return historyRequest(source_id, source_head, target_id, target_head, 8, @intCast(options.journal.max_log_bytes), null);
}

fn probed(source_id: u64, source_head: u64, target_id: u64, target_head: u64) rural.database.BranchHistoryRequest {
    return historyRequest(source_id, source_head, target_id, target_head, 8, @intCast(options.journal.max_log_bytes), InventoryProbe.run);
}

fn expectFenced(db: *Database, fenced: bool) !void {
    try std.testing.expectEqual(fenced, (try db.status()).recovery_required);
}

fn expectUsable(db: *Database) !void {
    var history = try db.captureBranchHistory(std.testing.allocator, historyOf(1, 1, 2, 2));
    defer history.deinit();
    try std.testing.expectEqual(history.sequence, history.replay.last_sequence);
    try std.testing.expectEqual(history.sequence, history.source.observed_sequence);
    try std.testing.expectEqual(history.sequence, history.target.observed_sequence);
    try std.testing.expectEqual(history.store_id, history.replay.store_id);
    try std.testing.expect(db.backend.wal.journal.recovery == .clean);
    try expectFenced(db, false);
}

fn expectRefusing(db: *Database) !void {
    try expectFenced(db, true);
    try std.testing.expectError(error.RecoveryRequired, put(db, 8, 1, 1, "refused"));
}

// The flag is the verdict. Sleep only bounds a missed wake; timeout still leaves callers to release and join.
fn waitUntil(flag: *std.atomic.Value(bool)) error{TestBarrierTimeout}!void {
    const io = std.testing.io;
    const deadline = Io.Clock.Timestamp.fromNow(io, .{ .raw = .fromMilliseconds(5_000), .clock = .awake });
    for (0..5_000) |_| {
        if (flag.load(.acquire)) return;
        if (Io.Clock.Timestamp.compare(.now(io, .awake), .gte, deadline)) break;
        Io.sleep(io, .fromMilliseconds(1), .awake) catch return error.TestBarrierTimeout;
    }
    if (flag.load(.acquire)) return;
    return error.TestBarrierTimeout;
}

fn joinThread(thread: std.Thread, release: *std.atomic.Value(bool), joined: *bool) void {
    if (joined.*) return;
    release.store(true, .release);
    thread.join();
    joined.* = true;
}

fn hooked(vtable: *Io.VTable) Io {
    vtable.* = std.testing.io.vtable.*;
    vtable.futexWait = Gate.futexWait;
    vtable.checkCancel = Gate.checkCancel;
    vtable.fileSync = Gate.sync;
    vtable.fileReadPositional = Gate.read;
    return .{ .userdata = std.testing.io.userdata, .vtable = vtable };
}

const InventoryProbe = struct {
    var calls: u32 = 0;
    var reads_at_call: u32 = 0;
    var seen_source: u64 = 0;
    var seen_target: u64 = 0;
    var reject = false;

    fn reset() void {
        calls = 0;
        reads_at_call = 0;
        seen_source = 0;
        seen_target = 0;
        reject = false;
    }

    fn run(infos: []const state.BranchInfo, source_id: state.BranchId, target_id: state.BranchId) anyerror!void {
        calls += 1;
        reads_at_call = if (Gate.active) |gate| gate.reads.load(.monotonic) else 0;
        seen_source = source_id;
        seen_target = target_id;
        if (infos.len == 0 or source_id == 0 or target_id == 0) return error.EmptyInventory;
        if (reject) return error.CallbackRejected;
    }
};

const Gate = struct {
    var active: ?*Gate = null;
    const Mode = enum { pass, cancel_writer, cancel_publication, cancel_locks, cancel_check, cancel_read, fault_read, hold_sync };
    mode: Mode = .pass,
    writer: *const u32 = undefined,
    publication: *const u32 = undefined,
    journal: Io.File.Handle = undefined,
    sync_seen: std.atomic.Value(bool) = .init(false),
    lock_seen: std.atomic.Value(bool) = .init(false),
    release: std.atomic.Value(bool) = .init(false),
    checks: std.atomic.Value(u32) = .init(0),
    reads: std.atomic.Value(u32) = .init(0),
    cancel_check_at: u32 = 0,

    fn prepare(self: *Gate, db: *Database, mode: Mode) void {
        self.mode = mode;
        self.journal = db.backend.wal.journal.file.handle;
        self.writer = @as(*const u32, @ptrCast(&db.writer_mutex.state.raw));
        self.publication = @as(*const u32, @ptrCast(&db.publication_mutex.state.raw));
        self.sync_seen.store(false, .monotonic);
        self.lock_seen.store(false, .monotonic);
        self.release.store(false, .monotonic);
        self.checks.store(0, .monotonic);
        self.reads.store(0, .monotonic);
        self.cancel_check_at = 0;
        active = self;
    }

    fn futexWait(userdata: ?*anyopaque, ptr: *const u32, expected: u32, timeout: Io.Timeout) Io.Cancelable!void {
        if (active) |gate| switch (gate.mode) {
            .cancel_writer => if (ptr == gate.writer) {
                gate.lock_seen.store(true, .release);
                return error.Canceled;
            } else {},
            .cancel_publication => if (ptr == gate.publication) {
                gate.lock_seen.store(true, .release);
                return error.Canceled;
            } else {},
            .cancel_locks => if (ptr == gate.writer or ptr == gate.publication) {
                gate.lock_seen.store(true, .release);
                return error.Canceled;
            } else {},
            .hold_sync => if (ptr == gate.writer) {
                gate.lock_seen.store(true, .release);
            } else {},
            .pass, .cancel_check, .cancel_read, .fault_read => {},
        };
        return std.testing.io.vtable.futexWait(userdata, ptr, expected, timeout);
    }

    fn checkCancel(userdata: ?*anyopaque) Io.Cancelable!void {
        if (active) |gate| if (gate.mode == .cancel_check) {
            const seen = gate.checks.fetchAdd(1, .monotonic);
            if (seen + 1 == gate.cancel_check_at) return error.Canceled;
        };
        return std.testing.io.vtable.checkCancel(userdata);
    }

    fn sync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        try std.testing.io.vtable.fileSync(userdata, file);
        const gate = active orelse return;
        if (gate.mode != .hold_sync or file.handle != gate.journal) return;
        gate.sync_seen.store(true, .release);
        waitUntil(&gate.release) catch return error.InputOutput;
    }

    fn read(userdata: ?*anyopaque, file: Io.File, data: []const []u8, offset: u64) Io.File.ReadPositionalError!usize {
        if (active) |gate| if (file.handle == gate.journal) {
            _ = gate.reads.fetchAdd(1, .monotonic);
            switch (gate.mode) {
                .cancel_read => return error.Canceled,
                .fault_read => return error.InputOutput,
                else => {},
            }
        };
        return std.testing.io.vtable.fileReadPositional(userdata, file, data, offset);
    }
};

const MutexHold = struct {
    mutex: *Io.Mutex,
    io: Io,
    held: std.atomic.Value(bool) = .init(false),
    release: std.atomic.Value(bool) = .init(false),
    failure: ?anyerror = null,

    fn run(self: *MutexHold) void {
        self.mutex.lock(self.io) catch |err| {
            self.failure = err;
            return;
        };
        self.held.store(true, .release);
        waitUntil(&self.release) catch {};
        self.mutex.unlock(self.io);
    }
};

const HistoryCall = struct {
    db: *Database,
    source_head: u64,
    target_id: u64 = 2,
    target_head: u64,
    value: ?History = null,
    failure: ?anyerror = null,

    fn run(self: *HistoryCall) void {
        self.value = self.db.captureBranchHistory(std.testing.allocator, historyOf(1, self.source_head, self.target_id, self.target_head)) catch |err| {
            self.failure = err;
            return;
        };
    }
};

fn markDirty(db: *Database, reason: rural.journal.RecoveryReason) void {
    db.backend.wal.journal.recovery = .{ .required = .{
        .reason = reason,
        .offset = 4,
        .valid_bytes = 4,
        .last_sequence = db.backend.wal.journal.last_sequence,
        .file_bytes = db.backend.wal.journal.size,
    } };
}

test "statusWithBranches keeps tombstones, equal ids, unknowns, closure, and recovery data" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var db = try Database.open(failing.allocator(), std.testing.io, tmp.dir, "status", options);
    defer db.close();
    try put(&db, 1, 1, 0, "base");
    try fork(&db);
    try transact(&db, 3, .{ .drop = .{ .branch_id = 2, .expected_head = 2 } });
    const frozen = failing.alloc_index;
    failing.fail_index = frozen;

    const same = try db.statusWithBranches(1, 1);
    try std.testing.expectEqual(same.first, same.second);
    try std.testing.expectEqual(@as(u64, 1), same.first.id);
    try std.testing.expect(!same.first.deleted);
    try std.testing.expectEqual(@as(usize, 1), same.first.record_count);
    try std.testing.expectEqual(@as(u64, 3), same.status.sequence);
    try std.testing.expect(!same.status.recovery_required);

    const tomb = try db.statusWithBranches(1, 2);
    try std.testing.expect(!tomb.first.deleted);
    try std.testing.expect(tomb.second.deleted);
    try std.testing.expectEqual(@as(u64, 2), tomb.second.id);
    try std.testing.expectEqual(@as(u64, 3), tomb.second.head);
    try std.testing.expectEqual(@as(usize, 0), tomb.second.record_count);
    try std.testing.expectEqual(tomb.status.store_id, db.store_id);
    try std.testing.expectEqual(@as(usize, 2), tomb.status.branch_slots);

    try std.testing.expectError(error.UnknownBranch, db.statusWithBranches(99, 2));
    try std.testing.expectError(error.UnknownBranch, db.statusWithBranches(1, 99));
    try std.testing.expectError(error.UnknownBranch, db.statusWithBranches(0, 2));
    try std.testing.expectError(error.UnknownBranch, db.statusWithBranches(1, 0));
    const twins = try db.statusWithBranches(2, 2);
    try std.testing.expect(twins.first.deleted and twins.second.deleted);
    try std.testing.expectEqual(twins.first.head, twins.second.head);

    db.recovery_required = true;
    const recovered = try db.statusWithBranches(2, 1);
    try std.testing.expect(recovered.status.recovery_required);
    try std.testing.expect(recovered.first.deleted);
    try std.testing.expect(!recovered.second.deleted);
    db.close();
    try std.testing.expectError(error.Closed, db.statusWithBranches(1, 2));
    try std.testing.expectError(error.Closed, db.statusWithBranches(0, 2));
    try std.testing.expectEqual(frozen, failing.alloc_index);
}

test "captureBranchHistory retains two roots for one branch id" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try openNamed(tmp.dir, std.testing.io, "same");
    defer db.close();
    try seed(&db);
    var history = try db.captureBranchHistory(std.testing.allocator, historyOf(1, 1, 1, 1));
    defer history.deinit();
    try std.testing.expectEqual(@as(u64, 1), history.source.branch_id);
    try std.testing.expectEqual(history.source.branch_id, history.target.branch_id);
    try std.testing.expectEqual(history.source.head, history.target.head);
    try std.testing.expectEqual(history.source.observed_sequence, history.target.observed_sequence);
    try std.testing.expectEqual(@as(u64, 2), history.sequence);
    try std.testing.expectEqualStrings("base", history.source.get("record").?);
    try std.testing.expectEqualStrings("base", history.target.get("record").?);
    try std.testing.expectEqual(@as(usize, 2), history.infos.len);
}

test "captureBranchHistory returns one coherent published boundary" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try openNamed(tmp.dir, std.testing.io, "boundary");
    defer db.close();
    try seed(&db);
    var history = try db.captureBranchHistory(std.testing.allocator, historyOf(1, 1, 2, 2));
    defer history.deinit();
    try std.testing.expectEqual(@as(u64, 2), history.sequence);
    try std.testing.expectEqual(history.sequence, history.replay.last_sequence);
    try std.testing.expectEqual(history.sequence, history.source.observed_sequence);
    try std.testing.expectEqual(history.sequence, history.target.observed_sequence);
    try std.testing.expectEqual(history.store_id, history.replay.store_id);
    try std.testing.expectEqual(history.store_id, db.store_id);
    try std.testing.expectEqual(@as(u64, 1), history.source.head);
    try std.testing.expectEqual(@as(u64, 2), history.target.head);
    try std.testing.expectEqualStrings("base", history.source.get("record").?);
    try std.testing.expectEqualStrings("base", history.target.get("record").?);
    try std.testing.expect(history.infos.len == 2 and history.infos[0].id < history.infos[1].id);
    try put(&db, 3, 1, 1, "later");
    try std.testing.expectEqualStrings("base", history.source.get("record").?);
    try std.testing.expectEqual(@as(u64, 2), history.replay.last_sequence);
    db.close();
    try std.testing.expectEqualStrings("base", history.target.get("record").?);
}

test "captureBranchHistory waits out unpublished sync and returns that publication" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable: Io.VTable = undefined;
    const io = hooked(&vtable);
    var gate: Gate = .{};
    defer Gate.active = null;
    var db = try openNamed(tmp.dir, io, "wait");
    defer db.close();
    gate.prepare(&db, .pass);
    try seed(&db);
    gate.prepare(&db, .hold_sync);

    const Writer = struct {
        db: *Database,
        failure: ?anyerror = null,
        fn run(self: *@This()) void {
            put(self.db, 3, 1, 1, "main-new") catch |err| {
                self.failure = err;
            };
        }
    };
    var writer: Writer = .{ .db = &db };
    const writer_thread = try std.Thread.spawn(.{}, Writer.run, .{&writer});
    var writer_joined = false;
    defer joinThread(writer_thread, &gate.release, &writer_joined);
    try waitUntil(&gate.sync_seen);

    var call: HistoryCall = .{ .db = &db, .source_head = 3, .target_head = 2 };
    defer if (call.value) |*value| value.deinit();
    const call_thread = try std.Thread.spawn(.{}, HistoryCall.run, .{&call});
    var call_joined = false;
    defer joinThread(call_thread, &gate.release, &call_joined);
    try waitUntil(&gate.lock_seen);
    gate.release.store(true, .release);
    writer_thread.join();
    writer_joined = true;
    call_thread.join();
    call_joined = true;
    if (writer.failure) |err| return err;
    if (call.failure) |err| return err;
    if (call.value == null) return error.MissingHistory;
    const history = &call.value.?;
    try std.testing.expectEqual(@as(u64, 3), history.sequence);
    try std.testing.expectEqual(history.sequence, history.replay.last_sequence);
    try std.testing.expectEqual(history.sequence, history.source.observed_sequence);
    try std.testing.expectEqual(history.sequence, history.target.observed_sequence);
    try std.testing.expectEqual(history.store_id, history.replay.store_id);
    try std.testing.expectEqualStrings("main-new", history.source.get("record").?);
    try std.testing.expectEqualStrings("base", history.target.get("record").?);
    try std.testing.expectEqual(@as(u64, 3), history.source.head);
    try std.testing.expectEqual(@as(u64, 2), history.target.head);
    try std.testing.expectEqual(@as(usize, 2), history.infos.len);
    try std.testing.expectEqual(@as(u64, 3), history.infos[0].head);
    try std.testing.expectEqual(@as(u64, 2), history.infos[1].head);
}

test "captureBranchHistory resolves both snapshots before expected heads" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable: Io.VTable = undefined;
    const io = hooked(&vtable);
    var gate: Gate = .{};
    defer Gate.active = null;

    {
        var db = try openNamed(tmp.dir, io, "closed");
        defer db.close();
        try seed(&db);
        db.recovery_required = true;
        var request = historyOf(1, 1, 99, 0);
        request.context = .{ .authorization_epoch = 9, .catalog_version = 9 };
        db.close();
        try std.testing.expectError(error.Closed, db.captureBranchHistory(std.testing.allocator, request));
    }
    {
        var db = try openNamed(tmp.dir, io, "context");
        defer db.close();
        try seed(&db);
        db.recovery_required = true;
        var bad_epoch = historyOf(1, 1, 99, 0);
        bad_epoch.context.authorization_epoch = 2;
        try std.testing.expectError(error.AuthorizationEpochMismatch, db.captureBranchHistory(std.testing.allocator, bad_epoch));
        var bad_catalog = historyOf(1, 1, 99, 0);
        bad_catalog.context.catalog_version = 2;
        try std.testing.expectError(error.CatalogVersionMismatch, db.captureBranchHistory(std.testing.allocator, bad_catalog));
        try std.testing.expectError(error.RecoveryRequired, db.captureBranchHistory(std.testing.allocator, historyOf(1, 1, 99, 0)));
        try expectFenced(&db, true);
    }
    {
        var db = try openNamed(tmp.dir, io, "lookup");
        defer db.close();
        gate.prepare(&db, .pass);
        try seed(&db);
        try std.testing.expectError(error.InvalidBranchId, db.captureBranchHistory(std.testing.allocator, historyOf(0, 1, 2, 0)));

        gate.prepare(&db, .fault_read);
        InventoryProbe.reset();
        InventoryProbe.reject = true;
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
        try std.testing.expectError(error.UnknownBranch, db.captureBranchHistory(failing.allocator(), probed(1, 0, 99, 0)));
        try std.testing.expectEqual(@as(u32, 0), InventoryProbe.calls);
        try std.testing.expectEqual(@as(u32, 0), gate.reads.load(.monotonic));
        try std.testing.expectEqual(@as(usize, 0), failing.allocations);
        try expectFenced(&db, false);
        gate.prepare(&db, .pass);
        InventoryProbe.reset();
        try expectUsable(&db);

        InventoryProbe.reset();
        try std.testing.expectError(error.BranchLimit, db.captureBranchHistory(std.testing.allocator, historyRequest(1, 1, 2, 2, 1, @intCast(options.journal.max_log_bytes), InventoryProbe.run)));
        try std.testing.expectEqual(@as(u32, 0), InventoryProbe.calls);
        try std.testing.expectError(error.StaleHead, db.captureBranchHistory(std.testing.allocator, historyOf(1, 0, 1, 0)));
        var same = try db.captureBranchHistory(std.testing.allocator, historyOf(1, 1, 1, 1));
        same.deinit();

        try transact(&db, 3, .{ .drop = .{ .branch_id = 2, .expected_head = 2 } });
        try std.testing.expectError(error.BranchDeleted, db.captureBranchHistory(std.testing.allocator, historyOf(1, 0, 2, 2)));
        var kept = try db.captureBranchHistory(std.testing.allocator, historyOf(1, 1, 1, 1));
        defer kept.deinit();
        try std.testing.expectEqual(@as(usize, 2), kept.infos.len);
        try std.testing.expect(kept.infos[1].deleted);
        try std.testing.expectEqual(@as(u64, 2), kept.infos[1].id);
    }
    {
        var db = try openNamed(tmp.dir, io, "stale");
        defer db.close();
        gate.prepare(&db, .pass);
        try seed(&db);
        markDirty(&db, .external_change);
        gate.prepare(&db, .fault_read);
        InventoryProbe.reset();
        InventoryProbe.reject = true;
        var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
        try std.testing.expectError(error.StaleHead, db.captureBranchHistory(failing.allocator(), probed(1, 0, 2, 0)));
        try std.testing.expectEqual(@as(u32, 0), InventoryProbe.calls);
        try std.testing.expectEqual(@as(u32, 0), gate.reads.load(.monotonic));
        try std.testing.expectEqual(@as(usize, 0), failing.allocations);
        try expectFenced(&db, false);
        try std.testing.expectEqual(rural.journal.RecoveryReason.external_change, db.backend.wal.journal.recovery.required.reason);
        try std.testing.expectEqual(@as(u64, 4), db.backend.wal.journal.recovery.required.offset);
    }
}

test "captureBranchHistory does not fence callback or clean replay failure" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable: Io.VTable = undefined;
    const io = hooked(&vtable);
    var gate: Gate = .{};
    defer Gate.active = null;
    var db = try openNamed(tmp.dir, io, "clean");
    defer db.close();
    gate.prepare(&db, .pass);
    try seed(&db);

    InventoryProbe.reset();
    try std.testing.expectError(error.BranchLimit, db.captureBranchHistory(std.testing.allocator, historyRequest(1, 1, 2, 2, 1, @intCast(options.journal.max_log_bytes), InventoryProbe.run)));
    try std.testing.expectEqual(@as(u32, 0), InventoryProbe.calls);

    gate.prepare(&db, .pass);
    InventoryProbe.reset();
    var history = try db.captureBranchHistory(std.testing.allocator, probed(1, 1, 2, 2));
    history.deinit();
    try std.testing.expectEqual(@as(u32, 1), InventoryProbe.calls);
    try std.testing.expectEqual(@as(u32, 0), InventoryProbe.reads_at_call);
    try std.testing.expect(gate.reads.load(.monotonic) > 0);
    try std.testing.expectEqual(@as(u64, 1), InventoryProbe.seen_source);
    try std.testing.expectEqual(@as(u64, 2), InventoryProbe.seen_target);

    gate.prepare(&db, .pass);
    InventoryProbe.reset();
    InventoryProbe.reject = true;
    try std.testing.expectError(error.CallbackRejected, db.captureBranchHistory(std.testing.allocator, probed(1, 1, 2, 2)));
    try std.testing.expectEqual(@as(u32, 1), InventoryProbe.calls);
    try std.testing.expectEqual(@as(u32, 0), gate.reads.load(.monotonic));
    try std.testing.expect(db.backend.wal.journal.recovery == .clean);
    try expectFenced(&db, false);
    InventoryProbe.reset();
    try expectUsable(&db);

    InventoryProbe.reset();
    var inventory = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, db.captureBranchHistory(inventory.allocator(), probed(1, 1, 2, 2)));
    try std.testing.expectEqual(@as(u32, 0), InventoryProbe.calls);
    try std.testing.expectEqual(@as(usize, 0), inventory.allocations);
    try expectFenced(&db, false);
    try expectUsable(&db);

    InventoryProbe.reset();
    gate.prepare(&db, .pass);
    var replay_fail = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    const saved = db.backend.wal.journal.allocator;
    db.backend.wal.journal.allocator = replay_fail.allocator();
    defer db.backend.wal.journal.allocator = saved;
    try std.testing.expectError(error.OutOfMemory, db.captureBranchHistory(std.testing.allocator, probed(1, 1, 2, 2)));
    db.backend.wal.journal.allocator = saved;
    try std.testing.expectEqual(@as(u32, 1), InventoryProbe.calls);
    try std.testing.expectEqual(@as(u32, 0), InventoryProbe.reads_at_call);
    try std.testing.expect(db.backend.wal.journal.recovery == .clean);
    try expectFenced(&db, false);
    try expectUsable(&db);

    gate.prepare(&db, .pass);
    InventoryProbe.reset();
    const capped = historyRequest(1, 1, 2, 2, 8, @as(u64, rural.journal.file_header_size - 1), InventoryProbe.run);
    try std.testing.expectError(error.LogLimitExceeded, db.captureBranchHistory(std.testing.allocator, capped));
    try std.testing.expectEqual(@as(u32, 1), InventoryProbe.calls);
    try std.testing.expectEqual(@as(u32, 0), gate.reads.load(.monotonic));
    try std.testing.expect(db.backend.wal.journal.recovery == .clean);
    try expectFenced(&db, false);
    try expectUsable(&db);

    gate.prepare(&db, .cancel_read);
    InventoryProbe.reset();
    try std.testing.expectError(error.Canceled, db.captureBranchHistory(std.testing.allocator, probed(1, 1, 2, 2)));
    try std.testing.expectEqual(@as(u32, 1), InventoryProbe.calls);
    try std.testing.expectEqual(@as(u32, 0), InventoryProbe.reads_at_call);
    try std.testing.expect(gate.reads.load(.monotonic) > 0);
    try std.testing.expect(db.backend.wal.journal.recovery == .clean);
    try expectFenced(&db, false);
    gate.prepare(&db, .pass);
    try expectUsable(&db);
}

test "captureBranchHistory fences dirty replay and explicit boundary mismatch" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable: Io.VTable = undefined;
    const io = hooked(&vtable);
    var gate: Gate = .{};
    defer Gate.active = null;

    {
        var db = try openNamed(tmp.dir, io, "already");
        defer db.close();
        gate.prepare(&db, .pass);
        try seed(&db);
        markDirty(&db, .sequence_mismatch);
        gate.prepare(&db, .pass);
        InventoryProbe.reset();
        try std.testing.expectError(error.RecoveryRequired, db.captureBranchHistory(std.testing.allocator, probed(1, 1, 2, 2)));
        try std.testing.expectEqual(@as(u32, 1), InventoryProbe.calls);
        try std.testing.expectEqual(@as(u32, 0), gate.reads.load(.monotonic));
        try std.testing.expectEqual(rural.journal.RecoveryReason.sequence_mismatch, db.backend.wal.journal.recovery.required.reason);
        try std.testing.expectEqual(@as(u64, 4), db.backend.wal.journal.recovery.required.offset);
        try expectRefusing(&db);
    }
    {
        var db = try openNamed(tmp.dir, io, "inspect");
        defer db.close();
        gate.prepare(&db, .pass);
        try seed(&db);
        var byte: [1]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 1), try db.backend.wal.journal.file.readPositionalAll(db.io, &byte, rural.journal.file_header_size));
        byte[0] ^= 0xff;
        try db.backend.wal.journal.file.writePositionalAll(db.io, &byte, rural.journal.file_header_size);
        gate.prepare(&db, .pass);
        InventoryProbe.reset();
        try std.testing.expect(db.backend.wal.journal.recovery == .clean);
        try std.testing.expectError(error.RecoveryRequired, db.captureBranchHistory(std.testing.allocator, probed(1, 1, 2, 2)));
        try std.testing.expectEqual(@as(u32, 1), InventoryProbe.calls);
        try std.testing.expect(gate.reads.load(.monotonic) > 0);
        try std.testing.expect(db.backend.wal.journal.recovery != .clean);
        try expectRefusing(&db);
    }
    {
        var db = try openNamed(tmp.dir, io, "store");
        defer db.close();
        gate.prepare(&db, .pass);
        try seed(&db);
        db.store_id[0] ^= 0x1;
        gate.prepare(&db, .pass);
        InventoryProbe.reset();
        try std.testing.expectError(error.BranchHistoryBoundaryMismatch, db.captureBranchHistory(std.testing.allocator, probed(1, 1, 2, 2)));
        try std.testing.expectEqual(@as(u32, 1), InventoryProbe.calls);
        try std.testing.expect(gate.reads.load(.monotonic) > 0);
        try std.testing.expect(db.backend.wal.journal.recovery == .clean);
        try expectRefusing(&db);
    }
    {
        var db = try openNamed(tmp.dir, io, "sequence");
        defer db.close();
        gate.prepare(&db, .pass);
        try seed(&db);
        db.backend.wal.engine.sequence += 1;
        gate.prepare(&db, .pass);
        InventoryProbe.reset();
        try std.testing.expectError(error.BranchHistoryBoundaryMismatch, db.captureBranchHistory(std.testing.allocator, probed(1, 1, 2, 2)));
        try std.testing.expectEqual(@as(u32, 1), InventoryProbe.calls);
        try std.testing.expect(gate.reads.load(.monotonic) > 0);
        try std.testing.expect(db.backend.wal.journal.recovery == .clean);
        try expectRefusing(&db);
    }
}

test "captureBranchHistory cancels admitted locks and checks and then stays usable" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable: Io.VTable = undefined;
    const io = hooked(&vtable);
    var gate: Gate = .{};
    defer Gate.active = null;

    const locks = [_]struct { name: []const u8, mode: Gate.Mode, publication: bool }{
        .{ .name = "writer", .mode = .cancel_writer, .publication = false },
        .{ .name = "publication", .mode = .cancel_publication, .publication = true },
    };
    for (locks) |spec| {
        var db = try openNamed(tmp.dir, io, spec.name);
        defer db.close();
        gate.prepare(&db, .pass);
        try seed(&db);
        gate.prepare(&db, spec.mode);
        var holder: MutexHold = .{ .mutex = if (spec.publication) &db.publication_mutex else &db.writer_mutex, .io = io };
        const holder_thread = try std.Thread.spawn(.{}, MutexHold.run, .{&holder});
        var holder_joined = false;
        defer joinThread(holder_thread, &holder.release, &holder_joined);
        try waitUntil(&holder.held);
        if (holder.failure) |err| return err;
        var call: HistoryCall = .{ .db = &db, .source_head = 1, .target_head = 2 };
        defer if (call.value) |*value| value.deinit();
        const call_thread = try std.Thread.spawn(.{}, HistoryCall.run, .{&call});
        var call_joined = false;
        defer joinThread(call_thread, &holder.release, &call_joined);
        try waitUntil(&gate.lock_seen);
        call_thread.join();
        call_joined = true;
        joinThread(holder_thread, &holder.release, &holder_joined);
        const failure = call.failure orelse return error.MissingCancel;
        try std.testing.expect(failure == error.Canceled);
        try std.testing.expect(call.value == null);
        try std.testing.expect(db.backend.wal.journal.recovery == .clean);
        gate.prepare(&db, .cancel_locks);
        try expectUsable(&db);
    }

    for ([_]u32{ 1, 2 }) |at| {
        var db = try openNamed(tmp.dir, io, if (at == 1) "check-1" else "check-2");
        defer db.close();
        gate.prepare(&db, .pass);
        try seed(&db);
        gate.prepare(&db, .cancel_check);
        gate.cancel_check_at = at;
        InventoryProbe.reset();
        try std.testing.expectError(error.Canceled, db.captureBranchHistory(std.testing.allocator, probed(1, 1, 2, 2)));
        try std.testing.expectEqual(at - 1, InventoryProbe.calls);
        try std.testing.expectEqual(@as(u32, 0), gate.reads.load(.monotonic));
        try std.testing.expect(db.backend.wal.journal.recovery == .clean);
        try expectFenced(&db, false);
        gate.prepare(&db, .pass);
        try expectUsable(&db);
    }
}
