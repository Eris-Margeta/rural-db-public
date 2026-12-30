const std = @import("std");
const rural = @import("rural");
const Database = rural.database.Database;
const state = rural.state_engine;
const group = rural.database.commit_group;
const Io = std.Io;

const options: rural.database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };
const Action = enum { create, put, replay, replay_wrong, reject, oom, cancel, capacity, advance };
const PhaseWitness = struct {
    threadlocal var active: ?*PhaseWitness = null;

    target: ?Io.File.Handle = null,
    owner: ?*Database = null,
    prepares: usize = 0,
    hooks: usize = 0,
    writes: usize = 0,
    syncs: usize = 0,
    prepares_at_hook: usize = 0,
    writes_at_hook: usize = 0,
    syncs_at_hook: usize = 0,
    write_before_hook: bool = false,
    sync_before_hook: bool = false,
    fail_sync: bool = false,
    observed_head_at_sync: ?u64 = null,

    fn hook(raw: *anyopaque) void {
        const self: *PhaseWitness = @ptrCast(@alignCast(raw));
        self.hooks += 1;
        self.prepares_at_hook = self.prepares;
        self.writes_at_hook = self.writes;
        self.syncs_at_hook = self.syncs;
    }

    fn write(userdata: ?*anyopaque, file: Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) Io.File.WritePositionalError!usize {
        if (active) |self| {
            if (self.target != null and self.target.? == file.handle) {
                self.writes += 1;
                if (self.hooks == 0) self.write_before_hook = true;
            }
        }
        return std.testing.io.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
    }

    fn sync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        if (active) |self| {
            if (self.target != null and self.target.? == file.handle) {
                self.syncs += 1;
                if (self.hooks == 0) self.sync_before_hook = true;
                if (self.owner) |db| {
                    var snapshot = db.snapshot(1, (db.status() catch return error.InputOutput).context) catch return error.InputOutput;
                    self.observed_head_at_sync = snapshot.head;
                    snapshot.deinit();
                }
                if (self.fail_sync) {
                    try std.testing.io.vtable.fileSync(userdata, file);
                    return error.InputOutput;
                }
            }
        }
        return std.testing.io.vtable.fileSync(userdata, file);
    }
};
const Spec = struct { id: u8, action: Action, key: []const u8 = "record", expected_head: ?u64 = null, phase: ?*PhaseWitness = null };

fn prepare(context: ?*anyopaque, allocator: std.mem.Allocator, engine: *const state.Engine, payload: []const u8) anyerror!group.Decision {
    const spec: *const Spec = @ptrCast(@alignCast(context.?));
    defer {
        if (spec.phase) |phase| phase.prepares += 1;
    }
    switch (spec.action) {
        .reject => return error.DomainRejected,
        .oom => return error.OutOfMemory,
        .cancel => return error.Canceled,
        .capacity => return error.RecordLimit,
        .replay, .replay_wrong => return .{ .replay = .{
            .receipt_epoch = engine.receipt_epochs.active,
            .context = engine.currentContext(),
            .branch_id = 1,
            .request_id = .{spec.id} ** 16,
            .logical_request_hash = .{if (spec.action == .replay_wrong) spec.id + 1 else spec.id} ** 32,
        } },
        else => {},
    }
    const command: state.Command = switch (spec.action) {
        .advance => .{ .advance_versions = .{
            .authorization_epoch = engine.authorizationEpoch() + 1,
            .catalog_version = engine.catalogVersion() + 1,
        } },
        .create, .put => block: {
            const mutations = try allocator.alloc(state.Mutation, 1);
            mutations[0] = if (spec.action == .create)
                .{ .create = .{ .key = spec.key, .value = payload } }
            else
                .{ .put = .{ .key = spec.key, .value = payload } };
            break :block .{ .batch = .{
                .branch_id = 1,
                .expected_head = spec.expected_head orelse try engine.branchHead(1),
                .mutations = mutations,
            } };
        },
        else => unreachable,
    };
    return .{ .request = .{
        .receipt_epoch = engine.receipt_epochs.active,
        .context = engine.currentContext(),
        .request_id = .{spec.id} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .logical_request_hash = .{spec.id} ** 32,
        .command = command,
    } };
}

fn member(spec: *Spec, payload: []const u8) group.Member {
    return .{ .payload = payload, .context = spec, .prepare = prepare };
}

fn serialEdit(db: *Database, id: u8, create: bool, head: u64, value: []const u8) !rural.database.CommitResult {
    const mutation: state.Mutation = if (create)
        .{ .create = .{ .key = "record", .value = value } }
    else
        .{ .put = .{ .key = "record", .value = value } };
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = &.{mutation} } };
    return db.transact(db.store_id, .{
        .receipt_epoch = (try db.status()).receipt_epoch,
        .context = (try db.status()).context,
        .request_id = .{id} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .logical_request_hash = .{id} ** 32,
        .command = command,
    });
}

fn serialEditWithHook(db: *Database, id: u8, create: bool, head: u64, value: []const u8, hook: ?rural.database.BeforeAppendHook) !rural.database.CommitResult {
    const mutation: state.Mutation = if (create)
        .{ .create = .{ .key = "record", .value = value } }
    else
        .{ .put = .{ .key = "record", .value = value } };
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = &.{mutation} } };
    return db.transactWithHook(db.store_id, .{
        .receipt_epoch = (try db.status()).receipt_epoch,
        .context = (try db.status()).context,
        .request_id = .{id} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .logical_request_hash = .{id} ** 32,
        .command = command,
    }, hook);
}

const SyncCounter = struct {
    threadlocal var target: ?Io.File.Handle = null;
    threadlocal var count: usize = 0;
    fn sync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        if (target == file.handle) count += 1;
        return std.testing.io.vtable.fileSync(userdata, file);
    }
};

const CountScratch = struct {
    backing: std.mem.Allocator,
    allocations: std.atomic.Value(usize) = .init(0),
    frees: std.atomic.Value(usize) = .init(0),
    live_allocations: std.atomic.Value(isize) = .init(0),

    fn allocator(self: *CountScratch) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn owner(raw: *anyopaque) *CountScratch {
        return @ptrCast(@alignCast(raw));
    }
    fn alloc(raw: *anyopaque, len: usize, alignment: std.mem.Alignment, return_address: usize) ?[*]u8 {
        const self = owner(raw);
        const ptr = self.backing.rawAlloc(len, alignment, return_address) orelse return null;
        _ = self.live_allocations.fetchAdd(1, .acq_rel);
        if (len == group.max_scratch_bytes) _ = self.allocations.fetchAdd(1, .acq_rel);
        return ptr;
    }
    fn resize(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, return_address: usize) bool {
        return owner(raw).backing.rawResize(memory, alignment, new_len, return_address);
    }
    fn remap(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, return_address: usize) ?[*]u8 {
        return owner(raw).backing.rawRemap(memory, alignment, new_len, return_address);
    }
    fn free(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, return_address: usize) void {
        const self = owner(raw);
        if (memory.len == group.max_scratch_bytes) _ = self.frees.fetchAdd(1, .acq_rel);
        _ = self.live_allocations.fetchSub(1, .acq_rel);
        self.backing.rawFree(memory, alignment, return_address);
    }
};

test "PF07 scratch owner serves two durable groups and releases at close" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = SyncCounter.sync;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var counted: CountScratch = .{ .backing = std.testing.allocator };
    var db = try Database.open(counted.allocator(), io, tmp.dir, "scratch-reuse", options);
    var closed = false;
    defer if (!closed) db.close();
    defer {
        SyncCounter.target = null;
        SyncCounter.count = 0;
    }
    SyncCounter.target = db.backend.wal.journal.file.handle;
    SyncCounter.count = 0;

    var specs = [_]Spec{
        .{ .id = 101, .action = .create, .key = "alpha" },
        .{ .id = 102, .action = .create, .key = "beta" },
        .{ .id = 103, .action = .put, .key = "alpha" },
        .{ .id = 104, .action = .create, .key = "gamma" },
        .{ .id = 101, .action = .replay },
        .{ .id = 102, .action = .replay },
    };
    var first = try db.transactGroup(db.store_id, &.{ member(&specs[0], "first-alpha"), member(&specs[1], "first-beta") });
    try std.testing.expectEqual(@as(usize, 1), first.stats.syncs);
    try std.testing.expectEqual(@as(usize, 1), SyncCounter.count);
    try std.testing.expect(first.outcomes[0] == .committed and first.outcomes[1] == .committed);
    const first_receipts = [_]state.Receipt{ first.outcomes[0].committed, first.outcomes[1].committed };
    first.deinit();
    var pinned = try db.snapshot(1, (try db.status()).context);
    try std.testing.expectEqualStrings("first-alpha", pinned.get("alpha").?);

    var second = try db.transactGroup(db.store_id, &.{ member(&specs[2], "second-alpha-longer"), member(&specs[3], "second-gamma") });
    try std.testing.expectEqual(@as(usize, 1), second.stats.syncs);
    try std.testing.expectEqual(@as(usize, 2), SyncCounter.count);
    try std.testing.expect(second.outcomes[0] == .committed and second.outcomes[1] == .committed);
    try std.testing.expectEqual(@as(u64, 3), second.outcomes[0].committed.sequence);
    try std.testing.expectEqual(@as(u64, 4), second.outcomes[1].committed.sequence);
    second.deinit();
    try std.testing.expectEqualStrings("first-alpha", pinned.get("alpha").?);
    pinned.deinit();
    var current = try db.snapshot(1, (try db.status()).context);
    try std.testing.expectEqualStrings("second-alpha-longer", current.get("alpha").?);
    try std.testing.expectEqualStrings("first-beta", current.get("beta").?);
    try std.testing.expectEqualStrings("second-gamma", current.get("gamma").?);
    current.deinit();
    for (first_receipts, 0..) |receipt, i| {
        const stored = try db.receipt(db.store_id, 1, .{specs[i].id} ** 16, (try db.status()).context);
        try std.testing.expectEqual(receipt, stored.?);
    }
    var replay = try db.transactGroup(db.store_id, &.{ member(&specs[4], ""), member(&specs[5], "") });
    try std.testing.expectEqual(@as(usize, 0), replay.stats.syncs);
    try std.testing.expectEqual(@as(usize, 2), SyncCounter.count);
    try std.testing.expectEqual(first_receipts[0], replay.outcomes[0].replayed);
    try std.testing.expectEqual(first_receipts[1], replay.outcomes[1].replayed);
    replay.deinit();
    // One owned scratch allocation for this Database, even after a replay-only
    // call. The old per-call allocation fails here with three allocations.
    try std.testing.expectEqual(@as(usize, 1), counted.allocations.load(.acquire));

    db.close();
    closed = true;
    SyncCounter.target = null;
    try std.testing.expectEqual(@as(usize, 1), counted.frees.load(.acquire));
    try std.testing.expectEqual(@as(isize, 0), counted.live_allocations.load(.acquire));
    const before_closed = counted.allocations.load(.acquire);
    try std.testing.expectError(error.Closed, db.transactGroup(db.store_id, &.{member(&specs[4], "")}));
    try std.testing.expectEqual(before_closed, counted.allocations.load(.acquire));

    var reopened = try Database.open(counted.allocator(), std.testing.io, tmp.dir, "scratch-reuse", options);
    var recovered = try reopened.snapshot(1, (try reopened.status()).context);
    try std.testing.expectEqualStrings("second-alpha-longer", recovered.get("alpha").?);
    try std.testing.expectEqualStrings("first-beta", recovered.get("beta").?);
    try std.testing.expectEqualStrings("second-gamma", recovered.get("gamma").?);
    recovered.deinit();
    for (first_receipts, 0..) |receipt, i| {
        try std.testing.expectEqual(receipt, (try reopened.receipt(reopened.store_id, 1, .{specs[i].id} ** 16, (try reopened.status()).context)).?);
    }
    reopened.close();
    try std.testing.expectEqual(@as(isize, 0), counted.live_allocations.load(.acquire));
}

test "PF07 accepted predecessors, individual rejection, staged replay and reopen match serial state" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = SyncCounter.sync;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(std.testing.allocator, io, tmp.dir, "groups", options);
    defer db.close();
    defer {
        SyncCounter.target = null;
        SyncCounter.count = 0;
    }
    SyncCounter.target = db.backend.wal.journal.file.handle;
    var specs = [_]Spec{
        .{ .id = 1, .action = .create },
        .{ .id = 2, .action = .create },
        .{ .id = 3, .action = .put },
        .{ .id = 1, .action = .replay },
    };
    const members = [_]group.Member{ member(&specs[0], "first"), member(&specs[1], "conflict"), member(&specs[2], "third"), member(&specs[3], "") };
    var result = try db.transactGroup(db.store_id, &members);
    defer result.deinit();
    try std.testing.expect(result.outcomes[0] == .committed);
    try std.testing.expect(result.outcomes[1] == .rejected);
    try std.testing.expect(result.outcomes[1].rejected == error.RecordExists);
    try std.testing.expect(result.outcomes[2] == .committed);
    try std.testing.expect(result.outcomes[3] == .replayed);
    try std.testing.expectEqual(@as(u64, 1), result.outcomes[3].replayed.sequence);
    try std.testing.expectEqual(@as(usize, 2), result.stats.frames);
    try std.testing.expectEqual(@as(usize, 1), result.stats.syncs);
    try std.testing.expectEqual(@as(usize, 1), SyncCounter.count);
    try std.testing.expectEqual(@as(usize, 1), result.stats.rejected);
    try std.testing.expectEqual(@as(u64, 2), (try db.status()).sequence);
    var serial = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "serial", options);
    defer serial.close();
    const serial_first = try serialEdit(&serial, 1, true, 0, "first");
    try std.testing.expectError(error.RecordExists, serialEdit(&serial, 2, true, 1, "conflict"));
    const serial_third = try serialEdit(&serial, 3, false, 1, "third");
    try std.testing.expectEqual(serial_first.receipt, result.outcomes[0].committed);
    try std.testing.expectEqual(serial_third.receipt, result.outcomes[2].committed);
    try std.testing.expectEqual((try serial.status()).sequence, (try db.status()).sequence);
    var current = try db.snapshot(1, (try db.status()).context);
    try std.testing.expectEqualStrings("third", current.get("record").?);
    current.deinit();
    db.close();
    SyncCounter.target = null;
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "groups", options);
    var recovered = try db.snapshot(1, (try db.status()).context);
    defer recovered.deinit();
    try std.testing.expectEqualStrings("third", recovered.get("record").?);
    var retry = try db.transactGroup(db.store_id, &.{member(&specs[3], "")});
    defer retry.deinit();
    try std.testing.expect(retry.outcomes[0] == .replayed);
    try std.testing.expectEqual(@as(usize, 0), retry.stats.syncs);
    try std.testing.expectEqual(@as(u64, 2), (try db.status()).sequence);
}

test "PF07 control versions precede later members and forged replay identity is rejected" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "ordered-control", options);
    defer db.close();
    var specs = [_]Spec{
        .{ .id = 1, .action = .advance },
        .{ .id = 2, .action = .create },
        .{ .id = 3, .action = .put, .expected_head = 99 },
        .{ .id = 2, .action = .replay_wrong },
        .{ .id = 2, .action = .replay },
    };
    var result = try db.transactGroup(db.store_id, &.{ member(&specs[0], ""), member(&specs[1], "new"), member(&specs[2], "stale"), member(&specs[3], ""), member(&specs[4], "") });
    defer result.deinit();
    try std.testing.expect(result.outcomes[0] == .committed);
    try std.testing.expect(result.outcomes[1] == .committed);
    try std.testing.expect(result.outcomes[2].rejected == error.HeadConflict);
    try std.testing.expect(result.outcomes[3].rejected == error.IdempotencyConflict);
    try std.testing.expect(result.outcomes[4] == .replayed);
    try std.testing.expectEqual(@as(usize, 2), result.stats.frames);
    try std.testing.expectEqual(@as(u64, 2), (try db.status()).sequence);
    const context = (try db.status()).context;
    try std.testing.expectEqual(@as(u64, 2), context.authorization_epoch);
    try std.testing.expectEqual(@as(u64, 2), context.catalog_version);
    var snap = try db.snapshot(1, context);
    try std.testing.expectEqualStrings("new", snap.get("record").?);
    snap.deinit();
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "ordered-control", options);
    try std.testing.expectEqual(context, (try db.status()).context);
}

const SyncFault = struct {
    threadlocal var target: ?Io.File.Handle = null;
    threadlocal var owner: ?*Database = null;
    threadlocal var observed_head: ?u64 = null;
    fn sync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        if (target == file.handle) {
            var snap = owner.?.snapshot(1, (owner.?.status() catch return error.InputOutput).context) catch return error.InputOutput;
            defer snap.deinit();
            observed_head = snap.head;
            return error.InputOutput;
        }
        return std.testing.io.vtable.fileSync(userdata, file);
    }
    fn reset() void {
        target = null;
        owner = null;
        observed_head = null;
    }
};

test "PF07 recovery fence refuses group before scratch allocation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = SyncFault.sync;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var counted: CountScratch = .{ .backing = std.testing.allocator };
    var db = try Database.open(counted.allocator(), io, tmp.dir, "fenced-scratch", options);
    defer db.close();
    defer SyncFault.reset();
    var first = Spec{ .id = 105, .action = .create, .key = "alpha" };
    var accepted = try db.transactGroup(db.store_id, &.{member(&first, "accepted")});
    try std.testing.expect(accepted.outcomes[0] == .committed);
    accepted.deinit();
    var second = Spec{ .id = 106, .action = .put, .key = "alpha" };
    SyncFault.target = db.backend.wal.journal.file.handle;
    SyncFault.owner = &db;
    var unknown = try db.transactGroup(db.store_id, &.{member(&second, "uncertain")});
    try std.testing.expect(unknown.outcomes[0] == .unknown);
    unknown.deinit();
    try std.testing.expect((try db.status()).recovery_required);
    const before_fence = counted.allocations.load(.acquire);
    SyncFault.reset();
    try std.testing.expectError(error.RecoveryRequired, db.transactGroup(db.store_id, &.{member(&second, "retry")}));
    try std.testing.expectEqual(before_fence, counted.allocations.load(.acquire));
}

test "PF07 staged replay is uncertain with its earlier member on failed shared sync" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = SyncFault.sync;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(std.testing.allocator, io, tmp.dir, "uncertain", options);
    defer db.close();
    defer SyncFault.reset();
    var older = Spec{ .id = 4, .action = .create };
    var previous = try db.transactGroup(db.store_id, &.{member(&older, "older")});
    previous.deinit();
    var specs = [_]Spec{ .{ .id = 4, .action = .replay }, .{ .id = 5, .action = .create, .key = "new-record" }, .{ .id = 5, .action = .replay } };
    SyncFault.target = db.backend.wal.journal.file.handle;
    SyncFault.owner = &db;
    var result = try db.transactGroup(db.store_id, &.{ member(&specs[0], ""), member(&specs[1], "durable-if-replayed"), member(&specs[2], "") });
    defer result.deinit();
    try std.testing.expect(result.outcomes[0] == .replayed);
    try std.testing.expect(result.outcomes[1] == .unknown);
    try std.testing.expect(result.outcomes[2] == .unknown);
    try std.testing.expectEqual(@as(usize, 2), result.stats.unknown);
    try std.testing.expectEqual(@as(?u64, 1), SyncFault.observed_head);
    try std.testing.expect((try db.status()).recovery_required);
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
    db.close();
    SyncFault.reset();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "uncertain", options);
    var snap = try db.snapshot(1, (try db.status()).context);
    defer snap.deinit();
    try std.testing.expectEqualStrings("durable-if-replayed", snap.get("new-record").?);
    var retry = try db.transactGroup(db.store_id, &.{member(&specs[2], "")});
    defer retry.deinit();
    try std.testing.expect(retry.outcomes[0] == .replayed);
}

test "PF07 cancellation and resource refusal before first append leave state unchanged" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "admission", options);
    defer db.close();
    var specs = [_]Spec{ .{ .id = 1, .action = .create }, .{ .id = 2, .action = .cancel }, .{ .id = 3, .action = .oom }, .{ .id = 4, .action = .capacity } };
    var too_many: [group.max_members + 1]group.Member = undefined;
    for (&too_many) |*slot| slot.* = member(&specs[0], "first");
    try std.testing.expectError(error.InvalidGroupSize, db.transactGroup(db.store_id, &too_many));
    try std.testing.expectError(error.Canceled, db.transactGroup(db.store_id, &.{ member(&specs[0], "first"), member(&specs[1], "") }));
    try std.testing.expectError(error.OutOfMemory, db.transactGroup(db.store_id, &.{ member(&specs[0], "first"), member(&specs[2], "") }));
    try std.testing.expectError(error.RecordLimit, db.transactGroup(db.store_id, &.{ member(&specs[0], "first"), member(&specs[3], "") }));
    const oversized = try std.testing.allocator.alloc(u8, group.max_encoded_intents + 1);
    defer std.testing.allocator.free(oversized);
    try std.testing.expectError(error.GroupPayloadLimit, db.transactGroup(db.store_id, &.{member(&specs[0], oversized)}));
    try std.testing.expectEqual(@as(u64, 0), (try db.status()).sequence);
    var snap = try db.snapshot(1, (try db.status()).context);
    defer snap.deinit();
    try std.testing.expect(snap.get("record") == null);
}

test "PF07 receipt admission failure aborts the entire staged group before I/O" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var bounded = options;
    bounded.state.max_receipts = 1_024;
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "receipt-limit", bounded);
    defer db.close();
    // Leave one receipt slot so a two-member group cannot admit both.
    var head: u64 = 0;
    var i: u32 = 0;
    while (i < 1_023) : (i += 1) {
        var rid: [16]u8 = .{0} ** 16;
        std.mem.writeInt(u32, rid[0..4], i, .little);
        var hash: [32]u8 = .{0} ** 32;
        std.mem.writeInt(u32, hash[0..4], i, .little);
        var value_buf: [24]u8 = undefined;
        const value = try std.fmt.bufPrint(&value_buf, "fill-{d}", .{i});
        const command: state.Command = .{ .batch = .{
            .branch_id = 1,
            .expected_head = head,
            .mutations = &.{.{ .put = .{ .key = "record", .value = value } }},
        } };
        const result = try db.transact(db.store_id, .{
            .receipt_epoch = (try db.status()).receipt_epoch,
            .context = (try db.status()).context,
            .request_id = rid,
            .request_hash = state.Engine.hashCommand(command),
            .logical_request_hash = hash,
            .command = command,
        });
        head = result.receipt.sequence;
    }
    const size_before = db.backend.wal.journal.size;
    const journal_before = try tmp.dir.readFileAlloc(std.testing.io, "receipt-limit/journal.log", std.testing.allocator, .limited(options.journal.max_log_bytes));
    defer std.testing.allocator.free(journal_before);
    var specs = [_]Spec{ .{ .id = 1, .action = .put, .key = "a" }, .{ .id = 2, .action = .put, .key = "b" } };
    try std.testing.expectError(error.ReceiptCapacity, db.transactGroup(db.store_id, &.{ member(&specs[0], "first"), member(&specs[1], "second") }));
    try std.testing.expectEqual(@as(u64, 1_023), (try db.status()).sequence);
    try std.testing.expectEqual(@as(usize, 1_023), (try db.status()).receipts);
    try std.testing.expectEqual(size_before, db.backend.wal.journal.size);
    const journal_after = try tmp.dir.readFileAlloc(std.testing.io, "receipt-limit/journal.log", std.testing.allocator, .limited(options.journal.max_log_bytes));
    defer std.testing.allocator.free(journal_after);
    try std.testing.expectEqualSlices(u8, journal_before, journal_after);
    db.close();
    db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "receipt-limit", bounded);
    try std.testing.expectEqual(@as(u64, 1_023), (try db.status()).sequence);
    try std.testing.expectEqual(@as(usize, 1_023), (try db.status()).receipts);
    var snap = try db.snapshot(1, (try db.status()).context);
    defer snap.deinit();
    try std.testing.expectEqualStrings("fill-1022", snap.get("record").?);
    try std.testing.expect(snap.get("a") == null);
    try std.testing.expect(snap.get("b") == null);
}

const WriteFault = struct {
    threadlocal var target: ?Io.File.Handle = null;
    threadlocal var writes: usize = 0;
    fn write(userdata: ?*anyopaque, file: Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) Io.File.WritePositionalError!usize {
        if (target == file.handle) {
            writes += 1;
            if (writes == 2) {
                _ = try std.testing.io.vtable.fileWritePositional(userdata, file, &.{}, &.{data[0][0..@min(data[0].len, 13)]}, 1, offset);
                return error.InputOutput;
            }
        }
        return std.testing.io.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
    }
};

test "PF07 journal reserves whole group before I/O and fences partial second frame" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var limited = try rural.journal.Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "limited", .{ .max_payload = 64, .max_log_bytes = rural.journal.file_header_size + 64 + 2 });
    defer limited.close();
    const frames = [_]rural.journal.GroupFrame{ .{ .sequence = 1, .kind = .transaction, .payload = "one" }, .{ .sequence = 2, .kind = .transaction, .payload = "two" } };
    try std.testing.expectError(error.LogLimitExceeded, limited.appendGroupExpected(&frames));
    try std.testing.expectEqual(@as(u64, rural.journal.file_header_size), limited.size);
    try std.testing.expectEqual(@as(u64, 0), limited.lastSequence());
    limited.close();
    var vtable = std.testing.io.vtable.*;
    vtable.fileWritePositional = WriteFault.write;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var journal = try rural.journal.Journal.open(std.testing.allocator, io, tmp.dir, "partial", .{ .max_payload = 64, .max_log_bytes = 4096 });
    defer journal.close();
    defer {
        WriteFault.target = null;
        WriteFault.writes = 0;
    }
    var one_byte: [1]u8 = undefined;
    var tiny = std.heap.FixedBufferAllocator.init(&one_byte);
    journal.allocator = tiny.allocator();
    try std.testing.expectError(error.OutOfMemory, journal.appendGroupExpected(&frames));
    journal.allocator = std.testing.allocator;
    try std.testing.expectEqual(@as(u64, rural.journal.file_header_size), journal.size);
    try std.testing.expect(journal.recovery == .clean);
    WriteFault.target = journal.file.handle;
    try std.testing.expectError(error.AppendOutcomeUnknown, journal.appendGroupExpected(&frames));
    try std.testing.expectEqual(@as(usize, 2), WriteFault.writes);
    try std.testing.expectEqual(@as(u64, 0), journal.lastSequence());
    try std.testing.expect(journal.recovery == .required);
    try std.testing.expectEqual(@as(u64, 1), try journal.synchronizeFailedPrefix());
    journal.close();
    WriteFault.target = null;
    var recovered = try rural.journal.Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "partial", .{ .max_payload = 64, .max_log_bytes = 4096 });
    defer recovered.close();
    try std.testing.expectEqual(@as(u64, 1), recovered.lastSequence());
    var replay = try recovered.replay();
    defer replay.deinit();
    try std.testing.expectEqualStrings("one", (try replay.next()).?.payload);
    try std.testing.expect((try replay.next()) == null);
}

fn groupAllocationFailure(allocator: std.mem.Allocator) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(allocator, std.testing.io, tmp.dir, "allocation", options);
    defer db.close();
    var specs = [_]Spec{ .{ .id = 80, .action = .create, .key = "first" }, .{ .id = 81, .action = .create, .key = "second" } };
    var result = db.transactGroup(db.store_id, &.{ member(&specs[0], "one"), member(&specs[1], "two") }) catch |err| {
        try std.testing.expectEqual(@as(u64, 0), (try db.status()).sequence);
        try std.testing.expectEqual(@as(u64, rural.journal.file_header_size), db.backend.wal.journal.size);
        try std.testing.expect(db.backend.wal.journal.recovery == .clean);
        return err;
    };
    defer result.deinit();
    try std.testing.expectEqual(@as(usize, 2), result.stats.accepted);
    try std.testing.expectEqual(@as(u64, 2), (try db.status()).sequence);
}

test "PF07 every allocation failure releases staged roots before any journal write" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, groupAllocationFailure, .{});
}

test "PF07 serial pre-append hook fires only for fresh work before journal I/O" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileWritePositional = PhaseWitness.write;
    vtable.fileSync = PhaseWitness.sync;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(std.testing.allocator, io, tmp.dir, "serial-hook", options);
    defer db.close();
    var observed: PhaseWitness = .{ .target = db.backend.wal.journal.file.handle, .owner = &db };
    PhaseWitness.active = &observed;
    defer PhaseWitness.active = null;
    const hook: rural.database.BeforeAppendHook = .{ .context = &observed, .run = PhaseWitness.hook };

    const first = try serialEditWithHook(&db, 1, true, 0, "first", hook);
    try std.testing.expect(!first.replayed);
    try std.testing.expectEqual(@as(usize, 1), observed.hooks);
    try std.testing.expectEqual(@as(usize, 0), observed.writes_at_hook);
    try std.testing.expectEqual(@as(usize, 0), observed.syncs_at_hook);
    try std.testing.expect(!observed.write_before_hook and !observed.sync_before_hook);
    try std.testing.expect(observed.writes > 0);
    try std.testing.expectEqual(@as(usize, 1), observed.syncs);
    try std.testing.expectEqual(@as(?u64, 0), observed.observed_head_at_sync);
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);

    const replay = try serialEditWithHook(&db, 1, true, 0, "first", hook);
    try std.testing.expect(replay.replayed);
    try std.testing.expectEqual(first.receipt, replay.receipt);
    try std.testing.expectError(error.RecordExists, serialEditWithHook(&db, 2, true, 1, "second", hook));
    try std.testing.expectEqual(@as(usize, 1), observed.hooks);
    try std.testing.expectEqual(@as(usize, 1), observed.syncs);

    const writes_before = observed.writes;
    const syncs_before = observed.syncs;
    const size_before = db.backend.wal.journal.size;
    const original_allocator = db.backend.wal.journal.allocator;
    var tiny_storage: [1]u8 = undefined;
    var tiny = std.heap.FixedBufferAllocator.init(&tiny_storage);
    db.backend.wal.journal.allocator = tiny.allocator();
    const oom = serialEditWithHook(&db, 3, false, 1, "third", hook);
    db.backend.wal.journal.allocator = original_allocator;
    try std.testing.expectError(error.OutOfMemory, oom);
    try std.testing.expectEqual(@as(usize, 2), observed.hooks);
    try std.testing.expectEqual(writes_before, observed.writes_at_hook);
    try std.testing.expectEqual(syncs_before, observed.syncs_at_hook);
    try std.testing.expectEqual(writes_before, observed.writes);
    try std.testing.expectEqual(syncs_before, observed.syncs);
    try std.testing.expectEqual(size_before, db.backend.wal.journal.size);
    try std.testing.expect(db.backend.wal.journal.recovery == .clean);
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);

    const later = try serialEdit(&db, 3, false, 1, "third"); // Legacy null-hook path still works.
    try std.testing.expect(!later.replayed);
    try std.testing.expectEqual(@as(usize, 2), observed.hooks);
    try std.testing.expectEqual(@as(u64, 2), (try db.status()).sequence);
}

test "PF07 group pre-append hook follows every staged decision and skips no-frame paths" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileWritePositional = PhaseWitness.write;
    vtable.fileSync = PhaseWitness.sync;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(std.testing.allocator, io, tmp.dir, "group-hook", options);
    var closed = false;
    defer if (!closed) db.close();
    var observed: PhaseWitness = .{ .target = db.backend.wal.journal.file.handle, .owner = &db };
    PhaseWitness.active = &observed;
    defer PhaseWitness.active = null;
    const hook: rural.database.BeforeAppendHook = .{ .context = &observed, .run = PhaseWitness.hook };
    var specs = [_]Spec{
        .{ .id = 1, .action = .create, .key = "alpha", .phase = &observed },
        .{ .id = 2, .action = .reject, .phase = &observed },
        .{ .id = 3, .action = .put, .key = "alpha", .phase = &observed },
        .{ .id = 1, .action = .replay, .phase = &observed },
        .{ .id = 3, .action = .replay, .phase = &observed },
        .{ .id = 4, .action = .cancel, .phase = &observed },
    };
    var mixed = try db.transactGroupWithHook(db.store_id, &.{ member(&specs[0], "first"), member(&specs[1], ""), member(&specs[2], "third"), member(&specs[3], "") }, hook);
    try std.testing.expect(mixed.outcomes[0] == .committed and mixed.outcomes[1] == .rejected and mixed.outcomes[2] == .committed and mixed.outcomes[3] == .replayed);
    try std.testing.expectEqual(@as(usize, 2), mixed.stats.frames);
    try std.testing.expectEqual(@as(usize, 1), mixed.stats.syncs);
    mixed.deinit();
    try std.testing.expectEqual(@as(usize, 4), observed.prepares);
    try std.testing.expectEqual(@as(usize, 4), observed.prepares_at_hook);
    try std.testing.expectEqual(@as(usize, 1), observed.hooks);
    try std.testing.expectEqual(@as(usize, 0), observed.writes_at_hook);
    try std.testing.expectEqual(@as(usize, 0), observed.syncs_at_hook);
    try std.testing.expect(!observed.write_before_hook and !observed.sync_before_hook);
    try std.testing.expect(observed.writes > 0);
    try std.testing.expectEqual(@as(usize, 1), observed.syncs);
    try std.testing.expectEqual(@as(?u64, 0), observed.observed_head_at_sync);
    try std.testing.expectEqual(@as(u64, 2), (try db.status()).sequence);

    var replay_only = try db.transactGroupWithHook(db.store_id, &.{ member(&specs[3], ""), member(&specs[4], "") }, hook);
    try std.testing.expect(replay_only.outcomes[0] == .replayed and replay_only.outcomes[1] == .replayed);
    replay_only.deinit();
    var rejected = try db.transactGroupWithHook(db.store_id, &.{member(&specs[1], "")}, hook);
    try std.testing.expect(rejected.outcomes[0] == .rejected);
    rejected.deinit();
    try std.testing.expectError(error.InvalidGroupSize, db.transactGroupWithHook(db.store_id, &.{}, hook));
    try std.testing.expectError(error.Canceled, db.transactGroupWithHook(db.store_id, &.{member(&specs[5], "")}, hook));
    try std.testing.expectEqual(@as(usize, 1), observed.hooks);
    try std.testing.expectEqual(@as(usize, 1), observed.syncs);

    db.close();
    closed = true;
    observed.target = null;
    observed.owner = null;
    try std.testing.expectError(error.Closed, db.transactGroupWithHook(db.store_id, &.{member(&specs[3], "")}, hook));
    try std.testing.expectEqual(@as(usize, 1), observed.hooks);
}

test "PF07 hook precedes failed sync and recovery fence but never certifies an append" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileWritePositional = PhaseWitness.write;
    vtable.fileSync = PhaseWitness.sync;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(std.testing.allocator, io, tmp.dir, "unknown-hook", options);
    defer db.close();
    var observed: PhaseWitness = .{ .target = db.backend.wal.journal.file.handle, .owner = &db, .fail_sync = true };
    PhaseWitness.active = &observed;
    defer PhaseWitness.active = null;
    const hook: rural.database.BeforeAppendHook = .{ .context = &observed, .run = PhaseWitness.hook };
    var spec = Spec{ .id = 1, .action = .create, .phase = &observed };
    var uncertain = try db.transactGroupWithHook(db.store_id, &.{member(&spec, "value")}, hook);
    try std.testing.expect(uncertain.outcomes[0] == .unknown);
    uncertain.deinit();
    try std.testing.expectEqual(@as(usize, 1), observed.prepares_at_hook);
    try std.testing.expectEqual(@as(usize, 1), observed.hooks);
    try std.testing.expectEqual(@as(usize, 0), observed.writes_at_hook);
    try std.testing.expectEqual(@as(usize, 0), observed.syncs_at_hook);
    try std.testing.expect(observed.writes > 0);
    try std.testing.expectEqual(@as(usize, 1), observed.syncs);
    try std.testing.expectEqual(@as(?u64, 0), observed.observed_head_at_sync);
    try std.testing.expect((try db.status()).recovery_required);
    try std.testing.expectEqual(@as(u64, 0), (try db.status()).sequence);
    observed.fail_sync = false;
    try std.testing.expectError(error.RecoveryRequired, db.transactGroupWithHook(db.store_id, &.{member(&spec, "retry")}, hook));
    try std.testing.expectEqual(@as(usize, 1), observed.hooks);
}

test "PF07 serial sync unknown calls hook once and fenced or closed retry calls none" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileWritePositional = PhaseWitness.write;
    vtable.fileSync = PhaseWitness.sync;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(std.testing.allocator, io, tmp.dir, "serial-hook-unknown", options);
    var closed = false;
    defer if (!closed) db.close();
    var observed: PhaseWitness = .{ .target = db.backend.wal.journal.file.handle, .owner = &db, .fail_sync = true };
    PhaseWitness.active = &observed;
    defer PhaseWitness.active = null;
    const hook: rural.database.BeforeAppendHook = .{ .context = &observed, .run = PhaseWitness.hook };
    const mutation: state.Mutation = .{ .create = .{ .key = "record", .value = "value" } };
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{mutation} } };
    const request: state.Request = .{
        .receipt_epoch = (try db.status()).receipt_epoch,
        .context = (try db.status()).context,
        .request_id = .{7} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .logical_request_hash = .{7} ** 32,
        .command = command,
    };
    try std.testing.expectError(error.AppendOutcomeUnknown, db.transactWithHook(db.store_id, request, hook));
    try std.testing.expectEqual(@as(usize, 1), observed.hooks);
    try std.testing.expectEqual(@as(usize, 0), observed.writes_at_hook);
    try std.testing.expectEqual(@as(usize, 0), observed.syncs_at_hook);
    try std.testing.expect(observed.writes > 0);
    try std.testing.expectEqual(@as(usize, 1), observed.syncs);
    try std.testing.expectEqual(@as(?u64, 0), observed.observed_head_at_sync);
    try std.testing.expect((try db.status()).recovery_required);
    try std.testing.expectEqual(@as(u64, 0), (try db.status()).sequence);
    observed.fail_sync = false;
    try std.testing.expectError(error.RecoveryRequired, db.transactWithHook(db.store_id, request, hook));
    try std.testing.expectEqual(@as(usize, 1), observed.hooks);
    db.close();
    closed = true;
    observed.target = null;
    observed.owner = null;
    try std.testing.expectError(error.Closed, db.transactWithHook(db.store_id, request, hook));
    try std.testing.expectEqual(@as(usize, 1), observed.hooks);
}

test "PF07 group append allocation failure after hook writes nothing and permits null-hook retry" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileWritePositional = PhaseWitness.write;
    vtable.fileSync = PhaseWitness.sync;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(std.testing.allocator, io, tmp.dir, "group-hook-oom", options);
    defer db.close();
    var observed: PhaseWitness = .{ .target = db.backend.wal.journal.file.handle, .owner = &db };
    PhaseWitness.active = &observed;
    defer PhaseWitness.active = null;
    const hook: rural.database.BeforeAppendHook = .{ .context = &observed, .run = PhaseWitness.hook };
    var spec = Spec{ .id = 1, .action = .create, .phase = &observed };
    const original_allocator = db.backend.wal.journal.allocator;
    var tiny_storage: [1]u8 = undefined;
    var tiny = std.heap.FixedBufferAllocator.init(&tiny_storage);
    db.backend.wal.journal.allocator = tiny.allocator();
    const oom = db.transactGroupWithHook(db.store_id, &.{member(&spec, "value")}, hook);
    db.backend.wal.journal.allocator = original_allocator;
    try std.testing.expectError(error.OutOfMemory, oom);
    try std.testing.expectEqual(@as(usize, 1), observed.prepares_at_hook);
    try std.testing.expectEqual(@as(usize, 1), observed.hooks);
    try std.testing.expectEqual(@as(usize, 0), observed.writes_at_hook);
    try std.testing.expectEqual(@as(usize, 0), observed.syncs_at_hook);
    try std.testing.expectEqual(@as(usize, 0), observed.writes);
    try std.testing.expectEqual(@as(usize, 0), observed.syncs);
    try std.testing.expectEqual(@as(u64, rural.journal.file_header_size), db.backend.wal.journal.size);
    try std.testing.expectEqual(@as(u64, 0), (try db.status()).sequence);
    try std.testing.expect(db.backend.wal.journal.recovery == .clean);
    var accepted = try db.transactGroup(db.store_id, &.{member(&spec, "value")});
    try std.testing.expect(accepted.outcomes[0] == .committed);
    accepted.deinit();
    try std.testing.expectEqual(@as(usize, 1), observed.hooks);
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
}

const ReasonAction = enum { create, replay, reject };
const ReasonSpec = struct {
    id: u8,
    action: ReasonAction,
    key: []const u8 = "record",
    staged: *?*state.Engine,
};

fn reasonPrepare(context: ?*anyopaque, allocator: std.mem.Allocator, engine: *const state.Engine, payload: []const u8) anyerror!group.Decision {
    const spec: *ReasonSpec = @ptrCast(@alignCast(context.?));
    spec.staged.* = @constCast(engine);
    switch (spec.action) {
        .reject => return error.DomainRejected,
        .replay => return .{ .replay = .{
            .receipt_epoch = engine.receipt_epochs.active,
            .context = engine.currentContext(),
            .branch_id = 1,
            .request_id = .{spec.id} ** 16,
            .logical_request_hash = .{spec.id} ** 32,
        } },
        .create => {},
    }
    const mutations = try allocator.alloc(state.Mutation, 1);
    mutations[0] = .{ .create = .{ .key = spec.key, .value = payload } };
    const command: state.Command = .{ .batch = .{
        .branch_id = 1,
        .expected_head = try engine.branchHead(1),
        .mutations = mutations,
    } };
    return .{ .request = .{
        .receipt_epoch = engine.receipt_epochs.active,
        .context = engine.currentContext(),
        .request_id = .{spec.id} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .logical_request_hash = .{spec.id} ** 32,
        .command = command,
    } };
}

fn reasonMember(spec: *ReasonSpec, payload: []const u8) group.Member {
    return .{ .payload = payload, .context = spec, .prepare = reasonPrepare };
}

fn bumpStaged(raw: *anyopaque) void {
    const staged: *?*state.Engine = @ptrCast(@alignCast(raw));
    staged.*.?.sequence += 1;
}

fn expectGroupReasons(result: group.Result, kept: state.Receipt, reason: ?anyerror) !void {
    switch (result.outcomes[0]) {
        .replayed => |receipt| try std.testing.expectEqual(kept, receipt),
        else => return error.ExpectedReplay,
    }
    switch (result.outcomes[1]) {
        .rejected => |err| try std.testing.expect(err == error.DomainRejected),
        else => return error.ExpectedRejected,
    }
    switch (result.outcomes[2]) {
        .unknown => |actual| try std.testing.expect(actual == reason),
        else => return error.ExpectedUnknown,
    }
    switch (result.outcomes[3]) {
        .unknown => |actual| try std.testing.expect(actual == reason),
        else => return error.ExpectedUnknown,
    }
    try std.testing.expectEqual(@as(usize, 1), result.stats.replayed);
    try std.testing.expectEqual(@as(usize, 1), result.stats.rejected);
    try std.testing.expectEqual(@as(usize, 2), result.stats.unknown);
    try std.testing.expectEqual(@as(usize, 0), result.stats.accepted);
}

fn reasonSpecs(staged: *?*state.Engine) [4]ReasonSpec {
    return .{
        .{ .id = 1, .action = .replay, .staged = staged },
        .{ .id = 9, .action = .reject, .staged = staged },
        .{ .id = 2, .action = .create, .key = "fresh", .staged = staged },
        .{ .id = 2, .action = .replay, .staged = staged },
    };
}

test "PF07 earlier replay keeps its receipt when a later group append is unknown" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = SyncFault.sync;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var db = try Database.open(std.testing.allocator, io, tmp.dir, "group-reason-append", options);
    defer db.close();
    defer SyncFault.reset();
    var older = Spec{ .id = 1, .action = .create, .key = "old-record" };
    var previous = try db.transactGroup(db.store_id, &.{member(&older, "kept")});
    const kept = previous.outcomes[0].committed;
    previous.deinit();
    var staged: ?*state.Engine = null;
    var specs = reasonSpecs(&staged);
    SyncFault.target = db.backend.wal.journal.file.handle;
    SyncFault.owner = &db;
    var result = try db.transactGroup(db.store_id, &.{
        reasonMember(&specs[0], ""),
        reasonMember(&specs[1], ""),
        reasonMember(&specs[2], "fresh"),
        reasonMember(&specs[3], ""),
    });
    defer result.deinit();
    try expectGroupReasons(result, kept, error.AppendOutcomeUnknown);
    try std.testing.expectEqual(kept.sequence, (try db.status()).sequence);
    try std.testing.expect((try db.status()).recovery_required);
}

test "PF07 synthetic sequence mismatch stores a null unknown reason" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "group-reason-mismatch", options);
    defer db.close();
    var older = Spec{ .id = 1, .action = .create, .key = "old-record" };
    var previous = try db.transactGroup(db.store_id, &.{member(&older, "kept")});
    const kept = previous.outcomes[0].committed;
    previous.deinit();
    var staged: ?*state.Engine = null;
    var specs = reasonSpecs(&staged);
    const hook: rural.database.BeforeAppendHook = .{ .context = @ptrCast(&staged), .run = bumpStaged };
    var result = try db.transactGroupWithHook(db.store_id, &.{
        reasonMember(&specs[0], ""),
        reasonMember(&specs[1], ""),
        reasonMember(&specs[2], "fresh"),
        reasonMember(&specs[3], ""),
    }, hook);
    defer result.deinit();
    try expectGroupReasons(result, kept, null);
    try std.testing.expectEqual(kept.sequence, (try db.status()).sequence);
    try std.testing.expect((try db.status()).recovery_required);
}
