const std = @import("std");
const rural = @import("rural");
const embedded = rural.embedded;
const state = rural.state_engine;
const documents = rural.documents;
const group = rural.database.commit_group;
const Io = std.Io;

const options: rural.database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };
const definition: rural.document_schema.Definition = .{
    .id = "note",
    .version = 1,
    .fields = &.{.{ .name = "title", .primitive = .string, .required = true, .max_len = 40 }},
};

comptime {
    const names = @typeInfo(embedded.ControlError).@"error_set".?;
    if (names.len != 3) @compileError("PF11 ControlError is exactly three errors");
    const fields = @typeInfo(state.Context).@"struct".fields;
    if (fields.len != 2) @compileError("context is freshness only");
}

fn expectFailure(actual: embedded.Failure, expected: embedded.Failure) !void {
    try std.testing.expectEqual(expected.category, actual.category);
    try std.testing.expectEqual(expected.operation, actual.operation);
    try std.testing.expectEqual(expected.no_effect, actual.no_effect);
    try std.testing.expectEqual(expected.attempt_admitted, actual.attempt_admitted);
    try std.testing.expectEqual(expected.diagnostic.inline_len, actual.diagnostic.inline_len);
    if (expected.diagnostic.static_name) |name| {
        try std.testing.expectEqualStrings(name, actual.diagnostic.static_name.?);
    } else try std.testing.expect(actual.diagnostic.static_name == null);
}

fn openSlot(slot: *embedded.Handle, allocator: std.mem.Allocator, io: Io, parent: Io.Dir, name: []const u8, open_options: rural.database.Options) !void {
    var diagnostic: embedded.Diagnostic = .{};
    try embedded.open(slot, allocator, io, parent, name, open_options, 1, 0, &diagnostic);
}

fn statusOf(slot: *embedded.Handle) !rural.database.Status {
    var out: embedded.Read(rural.database.Status) = undefined;
    embedded.status(slot, &out);
    return switch (out) {
        .success => |value| value,
        .failure => error.StatusFailed,
    };
}

fn contextOf(slot: *embedded.Handle) !state.Context {
    return (try statusOf(slot)).context;
}

fn documentWrite(id: u8, head: u64, body: []const u8) documents.Write {
    return .{
        .request_id = .{id} ** 16,
        .branch_id = 1,
        .expected_head = head,
        .collection = "projects",
        .id = "river",
        .schema = definition,
        .owner_id = "owner",
        .scope_id = "local",
        .body_json = body,
    };
}

fn requestFor(owner: rural.database.Status, id: u8, command: state.Command) state.Request {
    return .{
        .receipt_epoch = owner.receipt_epoch,
        .context = owner.context,
        .request_id = .{id} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    };
}

fn batchRequest(owner: rural.database.Status, id: u8, head: u64, comptime key: []const u8, comptime value: []const u8) state.Request {
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = &.{.{ .create = .{ .key = key, .value = value } }} } };
    return requestFor(owner, id, command);
}

test "PF11 version negotiation rejects every other pair before open" {
    try embedded.checkVersion(1, 0);
    try std.testing.expectError(error.UnsupportedApiVersion, embedded.checkVersion(1, 1));
    try std.testing.expectError(error.UnsupportedApiVersion, embedded.checkVersion(0, 0));
    try std.testing.expectError(error.UnsupportedApiVersion, embedded.checkVersion(2, 0));
    var storage: [@sizeOf(embedded.Handle)]u8 align(@alignOf(embedded.Handle)) = [_]u8{0x5A} ** @sizeOf(embedded.Handle);
    var diagnostic: embedded.Diagnostic = .{};
    try std.testing.expectError(error.UnsupportedApiVersion, embedded.open(@ptrCast(&storage), std.testing.allocator, std.testing.io, std.Io.Dir.cwd(), "..", options, 2, 0, &diagnostic));
    try std.testing.expectEqualStrings("UnsupportedApiVersion", diagnostic.static_name.?);
    for (storage) |byte| try std.testing.expectEqual(@as(u8, 0x5A), byte);
}

test "PF11 open exposes only the three control errors" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    var diagnostic: embedded.Diagnostic = .{};
    var storage: [@sizeOf(embedded.Handle)]u8 align(@alignOf(embedded.Handle)) = [_]u8{0x5A} ** @sizeOf(embedded.Handle);
    try std.testing.expectError(error.OutOfMemory, embedded.open(@ptrCast(&storage), failing.allocator(), std.testing.io, tmp.dir, "oom", options, 1, 0, &diagnostic));
    try std.testing.expectEqualStrings("OutOfMemory", diagnostic.static_name.?);
    for (storage) |byte| try std.testing.expectEqual(@as(u8, 0x5A), byte);

    diagnostic = .{};
    try std.testing.expectError(error.OpenFailed, embedded.open(@ptrCast(&storage), std.testing.allocator, std.testing.io, tmp.dir, "..", options, 1, 0, &diagnostic));
    try std.testing.expectEqualStrings("InvalidDirectoryName", diagnostic.static_name.?);
    for (storage) |byte| try std.testing.expectEqual(@as(u8, 0x5A), byte);
}

const SyncFault = struct {
    threadlocal var target: ?Io.File.Handle = null;
    threadlocal var fired: bool = false;
    fn sync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        if (target != null and target.? == file.handle) {
            try std.testing.io.vtable.fileSync(userdata, file);
            fired = true;
            return error.InputOutput;
        }
        return std.testing.io.vtable.fileSync(userdata, file);
    }
    fn reset() void {
        target = null;
        fired = false;
    }
};

fn faultIo(vtable: *Io.VTable) Io {
    vtable.* = std.testing.io.vtable.*;
    vtable.fileSync = SyncFault.sync;
    return .{ .userdata = std.testing.io.userdata, .vtable = vtable };
}

test "PF11 commit unknown then recovery fence" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    const io = faultIo(&vtable);
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, io, tmp.dir, "commit-unknown", options);
    defer embedded.close(&slot);
    SyncFault.target = slot.database.backend.wal.journal.file.handle;
    defer SyncFault.reset();
    var out: embedded.Mutation = undefined;
    const owner = try statusOf(&slot);
    embedded.transact(&slot, batchRequest(owner, 1, 0, "record", "value"), null, &out);
    try expectUnknown(out, .{
        .category = .commit_unknown,
        .operation = .commit,
        .diagnostic = .{ .static_name = "AppendOutcomeUnknown" },
        .no_effect = .unproven,
        .attempt_admitted = .yes,
    });
    try std.testing.expect((try statusOf(&slot)).recovery_required);
    embedded.transact(&slot, batchRequest(owner, 2, 0, "later", "nope"), null, &out);
    try expectUnknown(out, .{
        .category = .recovery,
        .operation = .recovery,
        .diagnostic = .{ .static_name = "RecoveryRequired" },
        .no_effect = .yes,
        .attempt_admitted = .yes,
    });
    embedded.close(&slot);
}

test "PF11 torn tail open is OpenFailed" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, std.testing.io, tmp.dir, "torn-tail", options);
    defer embedded.close(&slot);
    var out: embedded.Mutation = undefined;
    const owner = try statusOf(&slot);
    embedded.transact(&slot, batchRequest(owner, 1, 0, "record", "value"), null, &out);
    switch (out) {
        .committed => |receipt| try std.testing.expectEqual(@as(u64, 1), receipt.head),
        else => return error.TornTailSetup,
    }
    embedded.close(&slot);
    {
        var store = try tmp.dir.openDir(std.testing.io, "torn-tail", .{});
        defer store.close(std.testing.io);
        var journal = try store.openFile(std.testing.io, "journal.log", .{ .mode = .read_write });
        defer journal.close(std.testing.io);
        const end = (try journal.stat(std.testing.io)).size;
        try journal.writePositionalAll(std.testing.io, "RURALWA", end);
        try journal.sync(std.testing.io);
    }
    var reopened: [@sizeOf(embedded.Handle)]u8 align(@alignOf(embedded.Handle)) = [_]u8{0x5A} ** @sizeOf(embedded.Handle);
    var diagnostic: embedded.Diagnostic = .{};
    try std.testing.expectError(error.OpenFailed, embedded.open(@ptrCast(&reopened), std.testing.allocator, std.testing.io, tmp.dir, "torn-tail", options, 1, 0, &diagnostic));
    try std.testing.expectEqualStrings("RecoveryRequired", diagnostic.static_name.?);
    for (reopened) |byte| try std.testing.expectEqual(@as(u8, 0x5A), byte);
}

test "PF11 fully synced lost-ack reopens the committed record" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    const io = faultIo(&vtable);
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, io, tmp.dir, "lost-ack", options);
    var closed = false;
    defer if (!closed) embedded.close(&slot);
    SyncFault.target = slot.database.backend.wal.journal.file.handle;
    defer SyncFault.reset();
    var out: embedded.Mutation = undefined;
    const owner = try statusOf(&slot);
    const logical: state.Hash = .{9} ** 32;
    var mutations = [_]state.Mutation{.{ .create = .{ .key = "record", .value = "value" } }};
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &mutations } };
    const request: state.Request = .{
        .receipt_epoch = owner.receipt_epoch,
        .context = owner.context,
        .request_id = .{1} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .logical_request_hash = logical,
        .command = command,
    };
    embedded.transact(&slot, request, null, &out);
    try std.testing.expect(SyncFault.fired);
    try expectUnknown(out, .{
        .category = .commit_unknown,
        .operation = .commit,
        .diagnostic = .{ .static_name = "AppendOutcomeUnknown" },
        .no_effect = .unproven,
        .attempt_admitted = .yes,
    });
    const fenced = try statusOf(&slot);
    try std.testing.expect(fenced.recovery_required);
    try std.testing.expectEqual(owner.sequence, fenced.sequence);
    try std.testing.expectEqual(owner.receipts, fenced.receipts);
    SyncFault.reset();
    embedded.transact(&slot, request, null, &out);
    try expectUnknown(out, .{
        .category = .recovery,
        .operation = .recovery,
        .diagnostic = .{ .static_name = "RecoveryRequired" },
        .no_effect = .yes,
        .attempt_admitted = .yes,
    });
    embedded.close(&slot);
    closed = true;
    var reopened: embedded.Handle = undefined;
    try openSlot(&reopened, std.testing.allocator, std.testing.io, tmp.dir, "lost-ack", options);
    defer embedded.close(&reopened);
    try std.testing.expect(!(try statusOf(&reopened)).recovery_required);
    var snap: embedded.Read(state.Snapshot) = undefined;
    embedded.snapshot(&reopened, 1, try contextOf(&reopened), &snap);
    switch (snap) {
        .success => |*root| {
            defer root.deinit();
            try std.testing.expectEqualStrings("value", root.get("record").?);
        },
        .failure => return error.LostAckUnrecoverable,
    }
    var retry: embedded.Mutation = undefined;
    embedded.transact(&reopened, request, null, &retry);
    const kept = switch (retry) {
        .replayed => |receipt| receipt,
        else => return error.LostAckNotReplayed,
    };
    try std.testing.expectEqual(logical, kept.logical_request_hash.?);
    var again: embedded.Mutation = undefined;
    embedded.transact(&reopened, request, null, &again);
    switch (again) {
        .replayed => |receipt| try std.testing.expectEqual(kept, receipt),
        else => return error.LostAckReplayMismatch,
    }
    const recovered = try statusOf(&reopened);
    try std.testing.expectEqual(owner.sequence + 1, recovered.sequence);
    try std.testing.expectEqual(owner.receipts + 1, recovered.receipts);
}

test "PF11 rotation preserves the original retry namespace across reopen" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, std.testing.io, tmp.dir, "rotation", options);
    defer embedded.close(&slot);
    const original = try statusOf(&slot);
    const request = batchRequest(original, 1, 0, "record", "value");
    var out: embedded.Mutation = undefined;
    embedded.transact(&slot, request, null, &out);
    try std.testing.expect(out == .committed);
    const receipt = out.committed;
    try std.testing.expectEqual(original.receipt_epoch, receipt.receipt_epoch);

    const rotate = requestFor(original, 2, .{ .rotate_receipts = .{
        .expected_active = original.receipt_epoch,
        .new_floor = original.receipt_epoch,
    } });
    embedded.transact(&slot, rotate, null, &out);
    try std.testing.expect(out == .committed);
    const sequence = out.committed.sequence;
    const write = documentWrite(3, receipt.head, "{\"title\":\"River\"}");
    embedded.create(&slot, write, &out);
    try std.testing.expect(out == .rejected);
    try std.testing.expectEqualStrings("SealedEpoch", out.rejected.diagnostic.static_name.?);
    try std.testing.expectEqual(sequence, (try statusOf(&slot)).sequence);

    embedded.close(&slot);
    var reopened: embedded.Handle = undefined;
    try openSlot(&reopened, std.testing.allocator, std.testing.io, tmp.dir, "rotation", options);
    defer embedded.close(&reopened);
    const current = try statusOf(&reopened);
    try std.testing.expectEqual(original.store_id, current.store_id);
    try std.testing.expectEqual(original.receipt_epoch + 1, current.receipt_epoch);
    embedded.transact(&reopened, request, null, &out);
    try std.testing.expect(out == .replayed);
    try std.testing.expectEqual(receipt, out.replayed);

    const stale = batchRequest(original, 4, receipt.head, "other\n\x1b\"", "value");
    embedded.transact(&reopened, stale, null, &out);
    try std.testing.expect(out == .rejected);
    try std.testing.expectEqualStrings("SealedEpoch", out.rejected.diagnostic.static_name.?);
    var other_store = original.store_id;
    other_store[0] ^= 1;
    embedded.transact(&reopened, requestFor(current, 5, .{ .complete_profile = other_store }), null, &out);
    try std.testing.expect(out == .rejected);
    try std.testing.expectEqualStrings("WrongStore", out.rejected.diagnostic.static_name.?);
    try std.testing.expectEqual(sequence, (try statusOf(&reopened)).sequence);

    embedded.create(&reopened, write, &out);
    try std.testing.expect(out == .committed);
    try std.testing.expectEqual(current.receipt_epoch, out.committed.receipt_epoch);
}

const LiveSequenceHook = struct {
    database: *rural.database.Database,
    called: bool = false,

    fn run(raw: *anyopaque) void {
        const self: *LiveSequenceHook = @ptrCast(@alignCast(raw));
        self.called = true;
        self.database.backend.wal.engine.sequence += 2;
    }
};

test "PF11 a live sequence change before append still publishes the staged commit" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, std.testing.io, tmp.dir, "publication", options);
    defer embedded.close(&slot);
    var out: embedded.Mutation = undefined;
    const owner = try statusOf(&slot);
    const request = batchRequest(owner, 1, 0, "published-bytes", "kept");
    var hook = LiveSequenceHook{ .database = &slot.database };
    embedded.transact(&slot, request, .{ .context = &hook, .run = LiveSequenceHook.run }, &out);
    try std.testing.expect(hook.called);
    try std.testing.expect(out == .committed);
    const receipt = out.committed;
    try std.testing.expectEqual(owner.sequence + 1, receipt.sequence);
    const published = try statusOf(&slot);
    try std.testing.expectEqual(receipt.sequence, published.sequence);
    try std.testing.expect(!published.recovery_required);
    embedded.close(&slot);
    var again: embedded.Handle = undefined;
    try openSlot(&again, std.testing.allocator, std.testing.io, tmp.dir, "publication", options);
    defer embedded.close(&again);
    var snap: embedded.Read(state.Snapshot) = undefined;
    embedded.snapshot(&again, 1, try contextOf(&again), &snap);
    switch (snap) {
        .success => |*root| {
            defer root.deinit();
            try std.testing.expectEqualStrings("kept", root.get("published-bytes").?);
        },
        .failure => return error.ReplayMissing,
    }
    embedded.transact(&again, request, null, &out);
    try std.testing.expect(out == .replayed);
    try std.testing.expectEqual(receipt, out.replayed);
}

fn expectUnknown(actual: embedded.Mutation, expected: embedded.Failure) !void {
    switch (actual) {
        .unknown => |unknown| {
            try expectFailure(unknown.failure, expected);
            try std.testing.expect(unknown.receipt == null);
        },
        else => return error.WrongDisposition,
    }
}

const DirectorySync = struct {
    threadlocal var fail: bool = false;
    fn sync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        if (fail and (file.stat(std.testing.io) catch return error.InputOutput).kind == .directory) return error.InputOutput;
        return std.testing.io.vtable.fileSync(userdata, file);
    }
};

test "PF11 backup publication unknown stays unproven after rename" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = DirectorySync.sync;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, io, tmp.dir, "backup", options);
    defer embedded.close(&slot);
    DirectorySync.fail = true;
    defer DirectorySync.fail = false;
    var out: embedded.BackupResult = undefined;
    embedded.backupCreate(&slot, std.testing.allocator, tmp.dir, "published.ruralbk", .{ .max_backup_bytes = 1024 * 1024 }, &out);
    switch (out) {
        .unknown => |failure| try expectFailure(failure, .{
            .category = .backup_publication_unknown,
            .operation = .backup_publication,
            .diagnostic = .{ .static_name = "BackupPublicationUnknown" },
            .no_effect = .unproven,
            .attempt_admitted = .yes,
        }),
        else => return error.WrongDisposition,
    }
}

const Spec = struct {
    epoch: u64,
    id: u8,
    action: enum { create, replay, called },
    key: []const u8 = "record",
    calls: usize = 0,
};

fn prepare(context: ?*anyopaque, allocator: std.mem.Allocator, engine: *const state.Engine, payload: []const u8) anyerror!group.Decision {
    const spec: *Spec = @ptrCast(@alignCast(context.?));
    spec.calls += 1;
    if (spec.action == .replay) return .{ .replay = .{
        .receipt_epoch = spec.epoch,
        .context = engine.currentContext(),
        .branch_id = 1,
        .request_id = .{spec.id} ** 16,
        .logical_request_hash = .{spec.id} ** 32,
    } };
    const mutations = try allocator.alloc(state.Mutation, 1);
    mutations[0] = .{ .create = .{ .key = spec.key, .value = payload } };
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = try engine.branchHead(1), .mutations = mutations } };
    return .{ .request = .{
        .receipt_epoch = spec.epoch,
        .context = engine.currentContext(),
        .request_id = .{spec.id} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .logical_request_hash = .{spec.id} ** 32,
        .command = command,
    } };
}

test "PF11 group keeps an old replay and clears the new receipt" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    const io = faultIo(&vtable);
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, io, tmp.dir, "group-replay", options);
    defer embedded.close(&slot);
    var first_spec = Spec{ .epoch = slot.namespace.receipt_epoch, .id = 1, .action = .create };
    var first_storage: [1]embedded.MemberOutcome = undefined;
    var first: embedded.GroupResult = undefined;
    embedded.transactGroup(&slot, &.{.{ .payload = "old", .context = &first_spec, .prepare = prepare }}, null, &first_storage, &first);
    const kept = switch (first_storage[0]) {
        .committed => |receipt| receipt,
        else => return error.ExpectedCommit,
    };
    try std.testing.expect(first.batch == null);
    SyncFault.target = slot.database.backend.wal.journal.file.handle;
    defer SyncFault.reset();
    var specs = [_]Spec{ .{ .epoch = kept.receipt_epoch, .id = 1, .action = .replay }, .{ .epoch = kept.receipt_epoch, .id = 2, .action = .create, .key = "new-record" } };
    var storage: [2]embedded.MemberOutcome = undefined;
    var grouped: embedded.GroupResult = undefined;
    embedded.transactGroup(&slot, &.{
        .{ .payload = "", .context = &specs[0], .prepare = prepare },
        .{ .payload = "fresh", .context = &specs[1], .prepare = prepare },
    }, null, &storage, &grouped);
    try std.testing.expect(grouped.batch == null);
    switch (storage[0]) {
        .replayed => |receipt| try std.testing.expectEqual(kept, receipt),
        else => return error.ExpectedReplay,
    }
    switch (storage[1]) {
        .unknown => |unknown| {
            try std.testing.expect(unknown.receipt == null);
            try expectFailure(unknown.failure, .{
                .category = .commit_unknown,
                .operation = .commit,
                .diagnostic = .{ .static_name = "AppendOutcomeUnknown" },
                .no_effect = .unproven,
                .attempt_admitted = .yes,
            });
        },
        else => return error.WrongDisposition,
    }
}

test "PF11 repeated create keeps the returned replay receipt" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, std.testing.io, tmp.dir, "replay", options);
    defer embedded.close(&slot);
    var first: embedded.Mutation = undefined;
    var first_write = documentWrite(1, 0, "{\"title\":\"River\"}");
    first_write.logical_request_hash = .{1} ** 32;
    embedded.create(&slot, first_write, &first);
    const receipt = switch (first) {
        .committed => |value| value,
        else => {
            std.debug.print("PF11 replay first {s}\n", .{@tagName(first)});
            return error.ExpectedCommit;
        },
    };
    var second: embedded.Mutation = undefined;
    var second_write = documentWrite(1, 0, "{\"title\":\"River\"}");
    second_write.logical_request_hash = .{1} ** 32;
    embedded.create(&slot, second_write, &second);
    switch (second) {
        .replayed => |value| try std.testing.expectEqual(receipt, value),
        else => {
            std.debug.print("PF11 replay second {s}\n", .{@tagName(second)});
            return error.ExpectedReplay;
        },
    }
}

test "PF11 wrong group length does not call prepare" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, std.testing.io, tmp.dir, "length", options);
    defer embedded.close(&slot);
    var spec = Spec{ .epoch = slot.namespace.receipt_epoch, .id = 1, .action = .called };
    var storage: [0]embedded.MemberOutcome = .{};
    var out: embedded.GroupResult = undefined;
    embedded.transactGroup(&slot, &.{.{ .payload = "x", .context = &spec, .prepare = prepare }}, null, &storage, &out);
    try std.testing.expectEqual(@as(usize, 0), spec.calls);
    try std.testing.expectEqual(@as(usize, 0), out.members.len);
    try expectFailure(out.batch.?, .{
        .category = .unknown,
        .operation = .transact_group,
        .no_effect = .yes,
        .attempt_admitted = .no,
    });
    var empty_members: [0]group.Member = .{};
    var empty_storage: [0]embedded.MemberOutcome = .{};
    embedded.transactGroup(&slot, &empty_members, null, &empty_storage, &out);
    try expectFailure(out.batch.?, .{
        .category = .budget,
        .operation = .transact_group,
        .diagnostic = .{ .static_name = "InvalidGroupSize" },
        .no_effect = .yes,
        .attempt_admitted = .no,
    });
    const live = try statusOf(&slot);
    try std.testing.expectEqual(@as(u64, 0), live.sequence);
    try std.testing.expect(!live.recovery_required);
}

const NamedError = enum { recovery, append_unknown, publication_unknown, unmapped };

fn namedPrepare(context: ?*anyopaque, allocator: std.mem.Allocator, engine: *const state.Engine, payload: []const u8) anyerror!group.Decision {
    _ = allocator;
    _ = engine;
    _ = payload;
    const which: *NamedError = @ptrCast(@alignCast(context.?));
    return switch (which.*) {
        .recovery => error.RecoveryRequired,
        .append_unknown => error.AppendOutcomeUnknown,
        .publication_unknown => error.PublicationOutcomeUnknown,
        .unmapped => error.UnmappedCallbackName,
    };
}

fn namedCheckpoint(context: ?*anyopaque) anyerror!void {
    const which: *NamedError = @ptrCast(@alignCast(context.?));
    return switch (which.*) {
        .recovery => error.RecoveryRequired,
        .append_unknown => error.AppendOutcomeUnknown,
        .publication_unknown => error.PublicationOutcomeUnknown,
        .unmapped => error.UnmappedCallbackName,
    };
}

test "PF11 prepare and checkpoint name collisions stay ordinary failures" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, std.testing.io, tmp.dir, "collide", options);
    defer embedded.close(&slot);
    const names = [_]struct { which: NamedError, label: [:0]const u8 }{
        .{ .which = .recovery, .label = "RecoveryRequired" },
        .{ .which = .append_unknown, .label = "AppendOutcomeUnknown" },
        .{ .which = .publication_unknown, .label = "PublicationOutcomeUnknown" },
    };
    for (names) |item| {
        var which = item.which;
        var storage: [1]embedded.MemberOutcome = undefined;
        var grouped: embedded.GroupResult = undefined;
        embedded.transactGroup(&slot, &.{.{ .payload = "", .context = &which, .prepare = namedPrepare }}, null, &storage, &grouped);
        try std.testing.expect(grouped.batch == null);
        switch (storage[0]) {
            .rejected => |failure| try expectFailure(failure, .{
                .category = .unknown,
                .operation = .transact_group,
                .diagnostic = .{ .static_name = item.label },
                .no_effect = .yes,
                .attempt_admitted = .yes,
            }),
            else => return error.WrongDisposition,
        }
        const live = try statusOf(&slot);
        try std.testing.expect(!live.recovery_required);
        try std.testing.expectEqual(@as(u64, 0), live.sequence);
        var queried: embedded.Read(embedded.Cursor) = undefined;
        embedded.query(&slot, live.context, .{ .branch_id = 1, .collection = "projects", .limit = 1 }, .{ .budget = .{ .context = &which, .checkpoint = namedCheckpoint } }, &queried);
        switch (queried) {
            .failure => |failure| try expectFailure(failure, .{
                .category = .unknown,
                .operation = .query,
                .diagnostic = .{ .static_name = item.label },
                .no_effect = .yes,
                .attempt_admitted = .unproven,
            }),
            .success => return error.CursorEscaped,
        }
    }
    var unmapped = NamedError.unmapped;
    var storage: [1]embedded.MemberOutcome = undefined;
    var grouped: embedded.GroupResult = undefined;
    embedded.transactGroup(&slot, &.{.{ .payload = "", .context = &unmapped, .prepare = namedPrepare }}, null, &storage, &grouped);
    switch (storage[0]) {
        .rejected => |failure| try expectFailure(failure, .{
            .category = .unknown,
            .operation = .transact_group,
            .diagnostic = .{ .static_name = "UnmappedCallbackName" },
            .no_effect = .yes,
            .attempt_admitted = .yes,
        }),
        else => return error.WrongDisposition,
    }
}

test "PF11 direct and service head conflict are admitted and forbidden branch is not" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, std.testing.io, tmp.dir, "conflict", options);
    defer embedded.close(&slot);
    const owner = try statusOf(&slot);
    var direct: embedded.Mutation = undefined;
    embedded.transact(&slot, batchRequest(owner, 1, 9, "direct", "x"), null, &direct);
    switch (direct) {
        .rejected => |failure| try expectFailure(failure, .{
            .category = .conflict,
            .operation = .transact,
            .diagnostic = .{ .static_name = "HeadConflict" },
            .no_effect = .yes,
            .attempt_admitted = .yes,
        }),
        else => return error.WrongDisposition,
    }
    var created: embedded.Mutation = undefined;
    embedded.create(&slot, documentWrite(2, 9, "{\"title\":\"No\"}"), &created);
    switch (created) {
        .rejected => |failure| try expectFailure(failure, .{
            .category = .conflict,
            .operation = .create,
            .diagnostic = .{ .static_name = "HeadConflict" },
            .no_effect = .yes,
            .attempt_admitted = .yes,
        }),
        else => return error.WrongDisposition,
    }
    var forbidden: embedded.Mutation = undefined;
    var wrong_branch = documentWrite(3, 0, "{\"title\":\"No\"}");
    wrong_branch.branch_id = 2;
    embedded.create(&slot, wrong_branch, &forbidden);
    switch (forbidden) {
        .rejected => |failure| try expectFailure(failure, .{
            .category = .invalid,
            .operation = .create,
            .diagnostic = .{ .static_name = "ForbiddenBranch" },
            .no_effect = .yes,
            .attempt_admitted = .no,
        }),
        else => return error.WrongDisposition,
    }
}

test "PF11 failure retry restart and a context that grants nothing" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, std.testing.io, tmp.dir, "retry", options);
    var closed = false;
    defer if (!closed) embedded.close(&slot);
    var failed: embedded.Mutation = undefined;
    embedded.create(&slot, documentWrite(1, 4, "{\"title\":\"River\"}"), &failed);
    switch (failed) {
        .rejected => |failure| try std.testing.expectEqual(embedded.Fact.yes, failure.no_effect),
        else => {
            std.debug.print("PF11 retry reject {s}\n", .{@tagName(failed)});
            return error.ExpectedReject;
        },
    }
    var committed: embedded.Mutation = undefined;
    var committed_write = documentWrite(1, 0, "{\"title\":\"River\"}");
    committed_write.logical_request_hash = .{1} ** 32;
    embedded.create(&slot, committed_write, &committed);
    const receipt = switch (committed) {
        .committed => |value| value,
        else => {
            std.debug.print("PF11 retry commit {s}\n", .{@tagName(committed)});
            return error.ExpectedCommit;
        },
    };
    var stale: embedded.Read(state.Snapshot) = undefined;
    embedded.snapshot(&slot, 1, .{ .authorization_epoch = 0, .catalog_version = 0 }, &stale);
    switch (stale) {
        .failure => |failure| try expectFailure(failure, .{
            .category = .freshness,
            .operation = .snapshot,
            .diagnostic = .{ .static_name = "AuthorizationEpochMismatch" },
            .no_effect = .yes,
            .attempt_admitted = .unproven,
        }),
        .success => return error.ContextGranted,
    }
    var absent: embedded.Read(state.BranchInfo) = undefined;
    embedded.branchInfo(&slot, 9, try contextOf(&slot), &absent);
    switch (absent) {
        .failure => |failure| try std.testing.expect(failure.category == .absent and failure.no_effect == .yes and failure.attempt_admitted == .unproven),
        .success => return error.BranchInvented,
    }
    var missing: embedded.Read(?[]u8) = undefined;
    embedded.get(&slot, 1, "projects", "other", &missing);
    switch (missing) {
        .success => |value| try std.testing.expect(value == null),
        .failure => return error.MissingWasFailure,
    }
    embedded.close(&slot);
    closed = true;
    var restarted: embedded.Handle = undefined;
    try openSlot(&restarted, std.testing.allocator, std.testing.io, tmp.dir, "retry", options);
    defer embedded.close(&restarted);
    var got: embedded.Read(?[]u8) = undefined;
    embedded.get(&restarted, 1, "projects", "river", &got);
    const body = switch (got) {
        .success => |value| value orelse return error.LostWrite,
        .failure => |failure| {
            std.debug.print("PF11 restart read {s}\n", .{@tagName(failure.category)});
            return error.RestartRead;
        },
    };
    defer std.testing.allocator.free(body);
    try std.testing.expect(std.mem.indexOf(u8, body, "River") != null);
    var replay: embedded.Mutation = undefined;
    embedded.create(&restarted, committed_write, &replay);
    switch (replay) {
        .replayed => |value| try std.testing.expectEqual(receipt, value),
        else => {
            std.debug.print("PF11 restart replay {s}\n", .{@tagName(replay)});
            return error.ExpectedReplay;
        },
    }
    var fork_out: embedded.Mutation = undefined;
    embedded.fork(&restarted, try contextOf(&restarted), .{8} ** 16, null, .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = receipt.head }, null, &fork_out);
    const forked = switch (fork_out) {
        .committed => |value| value,
        else => {
            std.debug.print("PF11 fork {s}\n", .{@tagName(fork_out)});
            return error.Fork;
        },
    };
    var again: embedded.Mutation = undefined;
    embedded.fork(&restarted, try contextOf(&restarted), .{8} ** 16, null, .{ .source_branch_id = 1, .target_branch_id = 3, .expected_source_head = receipt.head }, null, &again);
    switch (again) {
        .replayed => |value| try std.testing.expectEqual(forked, value),
        else => {
            std.debug.print("PF11 fork replay {s}\n", .{@tagName(again)});
            return error.ExpectedReplay;
        },
    }
    var info: embedded.Read(state.BranchInfo) = undefined;
    embedded.branchInfo(&restarted, 3, try contextOf(&restarted), &info);
    const child = switch (info) {
        .success => |value| value,
        .failure => return error.BranchInfo,
    };
    var dropped: embedded.Mutation = undefined;
    embedded.drop(&restarted, try contextOf(&restarted), .{9} ** 16, null, .{ .branch_id = 3, .expected_head = child.head }, null, &dropped);
    try std.testing.expect(dropped == .committed);
}

test "PF11 snapshot remains readable after close" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, std.testing.io, tmp.dir, "after-close", options);
    var created: embedded.Mutation = undefined;
    embedded.create(&slot, documentWrite(1, 0, "{\"title\":\"River\"}"), &created);
    try std.testing.expect(created == .committed);
    var snap: embedded.Read(state.Snapshot) = undefined;
    embedded.snapshot(&slot, 1, try contextOf(&slot), &snap);
    const root = switch (snap) {
        .success => |value| value,
        .failure => return error.Snapshot,
    };
    embedded.close(&slot);
    embedded.close(&slot);
    var after: embedded.Read(rural.database.Status) = undefined;
    embedded.status(&slot, &after);
    switch (after) {
        .failure => |failure| try expectFailure(failure, .{
            .category = .closed,
            .operation = .status,
            .diagnostic = .{ .static_name = "Closed" },
            .no_effect = .yes,
            .attempt_admitted = .no,
        }),
        .success => return error.StillOpen,
    }
    try std.testing.expect(root.get("document/projects/river") != null);
    var mutable = root;
    mutable.deinit();
}

test "PF11 cancel releases a cursor once" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, std.testing.io, tmp.dir, "cursor", options);
    defer embedded.close(&slot);
    var created: embedded.Mutation = undefined;
    embedded.create(&slot, documentWrite(1, 0, "{\"title\":\"River\"}"), &created);
    var queried: embedded.Read(embedded.Cursor) = undefined;
    embedded.query(&slot, try contextOf(&slot), .{ .branch_id = 1, .collection = "projects", .limit = 5 }, .{}, &queried);
    var cursor = switch (queried) {
        .success => |value| value,
        .failure => return error.Query,
    };
    var step: embedded.Step = undefined;
    embedded.cursorNext(&cursor, &step);
    try std.testing.expect(step == .row);
    embedded.cursorNext(&cursor, &step);
    try std.testing.expect(step == .end);
    embedded.cursorCancel(&cursor);
    embedded.cursorCancel(&cursor);
    embedded.cursorDeinit(&cursor);
    embedded.cursorNext(&cursor, &step);
    switch (step) {
        .failure => |failure| try expectFailure(failure, .{
            .category = .unknown,
            .operation = .cursor_next,
            .diagnostic = .{ .static_name = "CursorReleased" },
            .no_effect = .yes,
            .attempt_admitted = .no,
        }),
        else => return error.UseAfterRelease,
    }
    var limited: embedded.Read(embedded.Cursor) = undefined;
    embedded.query(&slot, try contextOf(&slot), .{ .branch_id = 1, .collection = "projects", .limit = 0 }, .{}, &limited);
    switch (limited) {
        .failure => |failure| try std.testing.expect(failure.category == .budget and failure.operation == .query and failure.no_effect == .yes),
        .success => return error.UnboundedQuery,
    }
}

const Deny = struct {
    parent: std.mem.Allocator,
    armed: bool = false,
    denied: usize = 0,
    fn allocator(self: *Deny) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *Deny = @ptrCast(@alignCast(ctx));
        if (self.armed) {
            self.denied += 1;
            return null;
        }
        return self.parent.rawAlloc(len, alignment, ret_addr);
    }
    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *Deny = @ptrCast(@alignCast(ctx));
        if (self.armed) return false;
        return self.parent.rawResize(memory, alignment, new_len, ret_addr);
    }
    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *Deny = @ptrCast(@alignCast(ctx));
        if (self.armed) return null;
        return self.parent.rawRemap(memory, alignment, new_len, ret_addr);
    }
    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *Deny = @ptrCast(@alignCast(ctx));
        self.parent.rawFree(memory, alignment, ret_addr);
    }
};

test "PF11 owned failures are reported while the allocator grants nothing" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var deny = Deny{ .parent = std.testing.allocator };
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, deny.allocator(), std.testing.io, tmp.dir, "deny", options);
    defer {
        deny.armed = false;
        embedded.close(&slot);
    }
    var seeded: embedded.Mutation = undefined;
    embedded.create(&slot, documentWrite(1, 0, "{\"title\":\"River\"}"), &seeded);
    const head = switch (seeded) {
        .committed => |receipt| receipt.head,
        else => return error.Seed,
    };
    deny.armed = true;
    const before = deny.denied;
    var created: embedded.Mutation = undefined;
    var dock = documentWrite(2, head, "{\"title\":\"Dock\"}");
    dock.id = "dock";
    embedded.create(&slot, dock, &created);
    switch (created) {
        .rejected => |failure| try expectFailure(failure, .{
            .category = .capacity,
            .operation = .create,
            .diagnostic = .{ .static_name = "OutOfMemory" },
            .no_effect = .yes,
            .attempt_admitted = .unproven,
        }),
        else => return error.ReportedByAllocating,
    }
    try std.testing.expect(deny.denied > before);
    var snap: embedded.Read(state.Snapshot) = undefined;
    embedded.snapshot(&slot, 1, .{ .authorization_epoch = 1, .catalog_version = 1 }, &snap);
    switch (snap) {
        .failure => |failure| {
            try std.testing.expectEqual(embedded.Category.capacity, failure.category);
            try std.testing.expectEqual(@as(u8, 0), failure.diagnostic.inline_len);
        },
        .success => |*root| root.deinit(),
    }
    var listed: std.array_list.Managed([]u8) = .init(std.testing.allocator);
    defer listed.deinit();
    const marker = try std.testing.allocator.dupe(u8, "keep");
    try listed.append(marker);
    var list_out: embedded.ListResult = undefined;
    embedded.list(&slot, 1, "projects", &listed, &list_out);
    switch (list_out) {
        .failure => |failure| try std.testing.expectEqual(embedded.Category.capacity, failure.category),
        .success => return error.ExpectedFailure,
    }
    try std.testing.expectEqual(@as(usize, 1), listed.items.len);
    try std.testing.expectEqualStrings("keep", listed.items[0]);
    std.testing.allocator.free(listed.items[0]);
    var queried: embedded.Read(embedded.Cursor) = undefined;
    embedded.query(&slot, .{ .authorization_epoch = 1, .catalog_version = 1 }, .{ .branch_id = 1, .collection = "projects", .limit = 1 }, .{}, &queried);
    switch (queried) {
        .failure => |failure| try std.testing.expectEqual(embedded.Operation.query, failure.operation),
        .success => |*cursor| {
            embedded.cursorDeinit(cursor);
            return error.ExpectedFailure;
        },
    }
    var inventory: embedded.Read(rural.database.Database.BranchInventory) = undefined;
    embedded.branchInventory(&slot, deny.allocator(), .{ .authorization_epoch = 1, .catalog_version = 1 }, 4, &inventory);
    switch (inventory) {
        .failure => |failure| try std.testing.expectEqual(embedded.Category.capacity, failure.category),
        .success => |value| {
            std.testing.allocator.free(value.infos);
            return error.ExpectedFailure;
        },
    }
    var backup_out: embedded.BackupResult = undefined;
    embedded.backupCreate(&slot, deny.allocator(), tmp.dir, "none.ruralbk", .{ .max_backup_bytes = 1024 * 1024 }, &backup_out);
    switch (backup_out) {
        .rejected => |failure| {
            try std.testing.expectEqual(embedded.Category.capacity, failure.category);
            try std.testing.expectEqual(embedded.Fact.yes, failure.no_effect);
        },
        else => return error.ExpectedFailure,
    }
}

fn oomExercise(allocator: std.mem.Allocator) !void {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var diagnostic: embedded.Diagnostic = .{};
    var slot: embedded.Handle = undefined;
    embedded.open(&slot, allocator, std.testing.io, tmp.dir, "oom", options, 1, 0, &diagnostic) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return err,
    };
    defer embedded.close(&slot);
    var created: embedded.Mutation = undefined;
    embedded.create(&slot, documentWrite(1, 0, "{\"title\":\"River\"}"), &created);
    const head = switch (created) {
        .committed => |receipt| receipt.head,
        .rejected => |failure| return if (failure.category == .capacity) error.OutOfMemory else error.UnexpectedCreate,
        else => return error.UnexpectedCreate,
    };
    var got: embedded.Read(?[]u8) = undefined;
    embedded.get(&slot, 1, "projects", "river", &got);
    switch (got) {
        .success => |value| if (value) |body| allocator.free(body),
        .failure => |failure| return if (failure.category == .capacity) error.OutOfMemory else error.UnexpectedGet,
    }
    var listed: std.array_list.Managed([]u8) = .init(allocator);
    defer {
        for (listed.items) |item| allocator.free(item);
        listed.deinit();
    }
    var list_out: embedded.ListResult = undefined;
    embedded.list(&slot, 1, "projects", &listed, &list_out);
    switch (list_out) {
        .failure => |failure| return if (failure.category == .capacity) error.OutOfMemory else error.UnexpectedList,
        .success => {},
    }
    var context_out: embedded.Read(rural.database.Status) = undefined;
    embedded.status(&slot, &context_out);
    const context = switch (context_out) {
        .success => |value| value.context,
        .failure => |failure| return if (failure.category == .capacity) error.OutOfMemory else error.UnexpectedStatus,
    };
    var snap: embedded.Read(state.Snapshot) = undefined;
    embedded.snapshot(&slot, 1, context, &snap);
    switch (snap) {
        .success => |*root| root.deinit(),
        .failure => |failure| return if (failure.category == .capacity) error.OutOfMemory else error.UnexpectedSnapshot,
    }
    var pair: embedded.Read(rural.database.SnapshotPair) = undefined;
    embedded.snapshotPair(&slot, 1, 1, context, &pair);
    switch (pair) {
        .success => |*roots| roots.deinit(),
        .failure => |failure| return if (failure.category == .capacity) error.OutOfMemory else error.UnexpectedPair,
    }
    var queried: embedded.Read(embedded.Cursor) = undefined;
    embedded.query(&slot, context, .{ .branch_id = 1, .collection = "projects", .limit = 2 }, .{}, &queried);
    switch (queried) {
        .success => |*cursor| embedded.cursorDeinit(cursor),
        .failure => |failure| return if (failure.category == .capacity) error.OutOfMemory else error.UnexpectedQuery,
    }
    var inventory: embedded.Read(rural.database.Database.BranchInventory) = undefined;
    embedded.branchInventory(&slot, allocator, context, 4, &inventory);
    switch (inventory) {
        .success => |value| allocator.free(value.infos),
        .failure => |failure| return if (failure.category == .capacity) error.OutOfMemory else error.UnexpectedInventory,
    }
    var second: embedded.Mutation = undefined;
    var dock = documentWrite(4, head, "{\"title\":\"Dock\"}");
    dock.id = "dock";
    embedded.create(&slot, dock, &second);
    const next_head = switch (second) {
        .committed => |receipt| receipt.head,
        .rejected => |failure| return if (failure.category == .capacity) error.OutOfMemory else error.UnexpectedCreate,
        else => return error.UnexpectedCreate,
    };
    var relation: embedded.Mutation = undefined;
    embedded.createRelation(&slot, .{2} ** 16, 1, next_head, .{ .id = "river-dock", .from = "document/projects/river", .to = "document/projects/dock", .kind = "contains" }, &relation);
    switch (relation) {
        .committed, .replayed => {},
        .rejected => |failure| return if (failure.category == .capacity) error.OutOfMemory else error.UnexpectedRelation,
        .unknown => return error.UnexpectedRelation,
    }
    var backup_out: embedded.BackupResult = undefined;
    embedded.backupCreate(&slot, allocator, tmp.dir, "oom.ruralbk", .{ .max_backup_bytes = 1024 * 1024 }, &backup_out);
    switch (backup_out) {
        .rejected => |failure| if (failure.category == .capacity) return error.OutOfMemory,
        .unknown => |failure| if (failure.category == .capacity) return error.OutOfMemory,
        .published => {},
    }
    var spec = Spec{ .epoch = slot.namespace.receipt_epoch, .id = 3, .action = .create, .key = "oom-group" };
    var storage: [1]embedded.MemberOutcome = undefined;
    var grouped: embedded.GroupResult = undefined;
    embedded.transactGroup(&slot, &.{.{ .payload = "g", .context = &spec, .prepare = prepare }}, null, &storage, &grouped);
    if (grouped.batch) |failure| return if (failure.category == .capacity) error.OutOfMemory else error.UnexpectedGroup;
}

test "PF11 every owned result releases an induced allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, oomExercise, .{});
}

const Worker = struct {
    slot: *embedded.Handle,
    start: *Io.Event,
    stop: *std.atomic.Value(bool),
    entered: *std.atomic.Value(usize),
    failure: ?anyerror = null,
    kept: ?state.Snapshot = null,
    fn read(self: *Worker) void {
        self.start.waitUncancelable(std.testing.io);
        while (!self.stop.load(.acquire)) {
            var out: embedded.Read(state.Snapshot) = undefined;
            embedded.snapshot(self.slot, 1, .{ .authorization_epoch = 1, .catalog_version = 1 }, &out);
            _ = self.entered.fetchAdd(1, .release);
            switch (out) {
                .success => |snap| {
                    if (self.kept == null) self.kept = snap else {
                        var copy = snap;
                        copy.deinit();
                    }
                },
                .failure => |failure| if (failure.category == .closed) break,
            }
        }
    }
    fn write(self: *Worker) void {
        self.start.waitUncancelable(std.testing.io);
        var head: u64 = 1;
        var id: u8 = 20;
        while (!self.stop.load(.acquire) and id < 40) {
            var out: embedded.Mutation = undefined;
            var document = documentWrite(id, head, "{\"title\":\"More\"}");
            document.id = if (id == 20) "more" else "extra";
            embedded.create(self.slot, document, &out);
            _ = self.entered.fetchAdd(1, .release);
            switch (out) {
                .committed => |receipt| {
                    head = receipt.head;
                    id += 1;
                },
                .rejected => |failure| if (failure.category == .closed) break,
                else => {
                    self.failure = error.WriterUnknown;
                    break;
                },
            }
        }
    }
};

test "PF11 readers writer and drain then repeated close" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var debug: std.heap.DebugAllocator(.{ .thread_safe = true }) = .init;
    defer std.testing.expect(debug.deinit() == .ok) catch unreachable;
    const allocator = debug.allocator();
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, allocator, std.testing.io, tmp.dir, "concurrent", options);
    var created: embedded.Mutation = undefined;
    embedded.create(&slot, documentWrite(1, 0, "{\"title\":\"River\"}"), &created);
    try std.testing.expect(created == .committed);
    var early: embedded.Read(state.Snapshot) = undefined;
    embedded.snapshot(&slot, 1, try contextOf(&slot), &early);
    var kept = switch (early) {
        .success => |value| value,
        .failure => return error.Snapshot,
    };
    defer kept.deinit();
    var start: Io.Event = .unset;
    var stop = std.atomic.Value(bool).init(false);
    var entered = std.atomic.Value(usize).init(0);
    var readers = [_]Worker{
        .{ .slot = &slot, .start = &start, .stop = &stop, .entered = &entered },
        .{ .slot = &slot, .start = &start, .stop = &stop, .entered = &entered },
    };
    var writer = Worker{ .slot = &slot, .start = &start, .stop = &stop, .entered = &entered };
    const first = try std.Thread.spawn(.{}, Worker.read, .{&readers[0]});
    const second = try std.Thread.spawn(.{}, Worker.read, .{&readers[1]});
    const third = try std.Thread.spawn(.{}, Worker.write, .{&writer});
    start.set(std.testing.io);
    while (entered.load(.acquire) < 3) std.atomic.spinLoopHint();
    embedded.drain(&slot);
    stop.store(true, .release);
    first.join();
    second.join();
    third.join();
    if (writer.failure) |err| return err;
    var drained: embedded.Read(rural.database.Status) = undefined;
    embedded.status(&slot, &drained);
    switch (drained) {
        .failure => |failure| {
            try std.testing.expectEqual(embedded.Category.closed, failure.category);
            try std.testing.expectEqual(embedded.Fact.no, failure.attempt_admitted);
        },
        .success => return error.StillOpen,
    }
    embedded.close(&slot);
    embedded.close(&slot);
    try std.testing.expect(kept.get("document/projects/river") != null);
    for (&readers) |*reader| if (reader.kept) |*snap| {
        try std.testing.expect(snap.count() >= 1);
        snap.deinit();
    };
}

const PrefixKind = enum { invalid_prefix, custom_limit, unsupported_prefix, conflict_suffix, exists_suffix };

fn prefixPrepare(context: ?*anyopaque, allocator: std.mem.Allocator, engine: *const state.Engine, payload: []const u8) anyerror!group.Decision {
    _ = allocator;
    _ = engine;
    _ = payload;
    const which: *PrefixKind = @ptrCast(@alignCast(context.?));
    return switch (which.*) {
        .invalid_prefix => error.InvalidPrefixedCallback,
        .custom_limit => error.CustomLimit,
        .unsupported_prefix => error.UnsupportedPrefixed,
        .conflict_suffix => error.PrefixedConflict,
        .exists_suffix => error.PrefixedExists,
    };
}

fn prefixCheckpoint(context: ?*anyopaque) anyerror!void {
    const which: *PrefixKind = @ptrCast(@alignCast(context.?));
    return switch (which.*) {
        .invalid_prefix => error.InvalidPrefixedCallback,
        .custom_limit => error.CustomLimit,
        .unsupported_prefix => error.UnsupportedPrefixed,
        .conflict_suffix => error.PrefixedConflict,
        .exists_suffix => error.PrefixedExists,
    };
}

test "PF11 prefixed callback names stay unknown" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, std.testing.io, tmp.dir, "prefix", options);
    defer embedded.close(&slot);
    const cases = [_]struct { kind: PrefixKind, label: [:0]const u8 }{
        .{ .kind = .invalid_prefix, .label = "InvalidPrefixedCallback" },
        .{ .kind = .custom_limit, .label = "CustomLimit" },
        .{ .kind = .unsupported_prefix, .label = "UnsupportedPrefixed" },
        .{ .kind = .conflict_suffix, .label = "PrefixedConflict" },
        .{ .kind = .exists_suffix, .label = "PrefixedExists" },
    };
    for (cases) |item| {
        var kind = item.kind;
        var storage: [1]embedded.MemberOutcome = undefined;
        var grouped: embedded.GroupResult = undefined;
        embedded.transactGroup(&slot, &.{.{ .payload = "", .context = &kind, .prepare = prefixPrepare }}, null, &storage, &grouped);
        try std.testing.expect(grouped.batch == null);
        switch (storage[0]) {
            .rejected => |failure| try expectFailure(failure, .{
                .category = .unknown,
                .operation = .transact_group,
                .diagnostic = .{ .static_name = item.label },
                .no_effect = .yes,
                .attempt_admitted = .yes,
            }),
            else => return error.WrongDisposition,
        }
        var queried: embedded.Read(embedded.Cursor) = undefined;
        embedded.query(&slot, .{ .authorization_epoch = 1, .catalog_version = 1 }, .{ .branch_id = 1, .collection = "projects", .limit = 1 }, .{ .budget = .{ .context = &kind, .checkpoint = prefixCheckpoint } }, &queried);
        switch (queried) {
            .failure => |failure| try expectFailure(failure, .{
                .category = .unknown,
                .operation = .query,
                .diagnostic = .{ .static_name = item.label },
                .no_effect = .yes,
                .attempt_admitted = .unproven,
            }),
            .success => return error.CursorEscaped,
        }
    }
}

test "PF11 unequal group storage is an empty unknown failure" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, std.testing.io, tmp.dir, "length-unknown", options);
    defer embedded.close(&slot);
    var spec = Spec{ .epoch = slot.namespace.receipt_epoch, .id = 1, .action = .called };
    var storage: [0]embedded.MemberOutcome = .{};
    var out: embedded.GroupResult = undefined;
    embedded.transactGroup(&slot, &.{.{ .payload = "x", .context = &spec, .prepare = prepare }}, null, &storage, &out);
    try std.testing.expectEqual(@as(usize, 0), spec.calls);
    try std.testing.expectEqual(@as(usize, 0), out.members.len);
    try expectFailure(out.batch.?, .{
        .category = .unknown,
        .operation = .transact_group,
        .no_effect = .yes,
        .attempt_admitted = .no,
    });
    const live = try statusOf(&slot);
    try std.testing.expectEqual(@as(u64, 0), live.sequence);
}

test "PF11 released cursor stays category unknown" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, std.testing.io, tmp.dir, "cursor-unknown", options);
    defer embedded.close(&slot);
    var created: embedded.Mutation = undefined;
    embedded.create(&slot, documentWrite(1, 0, "{\"title\":\"River\"}"), &created);
    var queried: embedded.Read(embedded.Cursor) = undefined;
    embedded.query(&slot, try contextOf(&slot), .{ .branch_id = 1, .collection = "projects", .limit = 5 }, .{}, &queried);
    var cursor = switch (queried) {
        .success => |value| value,
        .failure => return error.Query,
    };
    embedded.cursorCancel(&cursor);
    var step: embedded.Step = undefined;
    embedded.cursorNext(&cursor, &step);
    switch (step) {
        .failure => |failure| try expectFailure(failure, .{
            .category = .unknown,
            .operation = .cursor_next,
            .diagnostic = .{ .static_name = "CursorReleased" },
            .no_effect = .yes,
            .attempt_admitted = .no,
        }),
        else => return error.UseAfterRelease,
    }
    embedded.cursorDeinit(&cursor);
}

test "PF11 fresh snapshot clone allocates nothing" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var deny = Deny{ .parent = std.testing.allocator };
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, deny.allocator(), std.testing.io, tmp.dir, "zero-snap", options);
    defer {
        deny.armed = false;
        embedded.close(&slot);
    }
    deny.armed = true;
    const before = deny.denied;
    var snap: embedded.Read(state.Snapshot) = undefined;
    embedded.snapshot(&slot, 1, .{ .authorization_epoch = 1, .catalog_version = 1 }, &snap);
    switch (snap) {
        .success => |*root| {
            try std.testing.expectEqual(before, deny.denied);
            try std.testing.expect(root.get("document/projects/river") == null);
            root.deinit();
        },
        .failure => return error.SpuriousSnapshotFailure,
    }
}

const BlockHook = struct {
    entered: *Io.Event,
    release: *Io.Event,
    fn run(context: *anyopaque) void {
        const self: *BlockHook = @ptrCast(@alignCast(context));
        self.entered.set(std.testing.io);
        self.release.waitUncancelable(std.testing.io);
    }
};

fn overlapTransact(slot: *embedded.Handle, owner: rural.database.Status, hook: *BlockHook, out: *embedded.Mutation) void {
    embedded.transact(slot, batchRequest(owner, 7, 0, "overlap", "row"), .{ .context = hook, .run = BlockHook.run }, out);
}

fn overlapClose(slot: *embedded.Handle, started: *std.atomic.Value(bool), finished: *std.atomic.Value(bool)) void {
    started.store(true, .release);
    embedded.close(slot);
    finished.store(true, .release);
}

test "PF11 close stays inside an admitted hook until that hook returns" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var debug: std.heap.DebugAllocator(.{ .thread_safe = true }) = .init;
    defer std.testing.expect(debug.deinit() == .ok) catch unreachable;
    const allocator = debug.allocator();
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, allocator, std.testing.io, tmp.dir, "overlap", options);
    var entered: Io.Event = .unset;
    var release: Io.Event = .unset;
    var hook = BlockHook{ .entered = &entered, .release = &release };
    var mutation: embedded.Mutation = undefined;
    const worker = try std.Thread.spawn(.{}, overlapTransact, .{ &slot, try statusOf(&slot), &hook, &mutation });
    entered.waitUncancelable(std.testing.io);
    var prior: embedded.Read(state.Snapshot) = undefined;
    embedded.snapshot(&slot, 1, .{ .authorization_epoch = 1, .catalog_version = 1 }, &prior);
    var kept = switch (prior) {
        .success => |value| value,
        .failure => {
            release.set(std.testing.io);
            worker.join();
            return error.Snapshot;
        },
    };
    defer kept.deinit();
    var started = std.atomic.Value(bool).init(false);
    var finished = std.atomic.Value(bool).init(false);
    const closer = std.Thread.spawn(.{}, overlapClose, .{ &slot, &started, &finished }) catch |err| {
        release.set(std.testing.io);
        worker.join();
        return err;
    };
    while (!started.load(.acquire)) std.atomic.spinLoopHint();
    const still_inside = !finished.load(.acquire);
    release.set(std.testing.io);
    worker.join();
    closer.join();
    try std.testing.expect(still_inside);
    try std.testing.expect(finished.load(.acquire));
    switch (mutation) {
        .committed => |receipt| try std.testing.expect(receipt.sequence != 0),
        else => return error.ExpectedCommit,
    }
    try std.testing.expect(kept.get("overlap") == null);
}

test "PF11 returned objects remain usable after close" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var debug: std.heap.DebugAllocator(.{ .thread_safe = true }) = .init;
    defer std.testing.expect(debug.deinit() == .ok) catch unreachable;
    const allocator = debug.allocator();
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, allocator, std.testing.io, tmp.dir, "retained", options);
    defer embedded.close(&slot);
    var created: embedded.Mutation = undefined;
    embedded.create(&slot, documentWrite(1, 0, "{\"title\":\"River\"}"), &created);
    try std.testing.expect(created == .committed);
    var got: embedded.Read(?[]u8) = undefined;
    embedded.get(&slot, 1, "projects", "river", &got);
    const body = switch (got) {
        .success => |value| value orelse return error.Missing,
        .failure => return error.Get,
    };
    var listed: std.array_list.Managed([]u8) = .init(allocator);
    var list_out: embedded.ListResult = undefined;
    embedded.list(&slot, 1, "projects", &listed, &list_out);
    try std.testing.expect(list_out == .success and listed.items.len == 1);
    var queried: embedded.Read(embedded.Cursor) = undefined;
    embedded.query(&slot, .{ .authorization_epoch = 1, .catalog_version = 1 }, .{ .branch_id = 1, .collection = "projects", .limit = 4 }, .{}, &queried);
    var cursor = switch (queried) {
        .success => |value| value,
        .failure => return error.Query,
    };
    var step: embedded.Step = undefined;
    embedded.cursorNext(&cursor, &step);
    const row = switch (step) {
        .row => |value| value,
        else => return error.Cursor,
    };
    var inventory: embedded.Read(rural.database.Database.BranchInventory) = undefined;
    embedded.branchInventory(&slot, allocator, .{ .authorization_epoch = 1, .catalog_version = 1 }, 4, &inventory);
    const infos = switch (inventory) {
        .success => |value| value.infos,
        .failure => return error.Inventory,
    };
    embedded.close(&slot);
    try std.testing.expect(std.mem.indexOf(u8, body, "River") != null);
    try std.testing.expect(std.mem.indexOf(u8, listed.items[0], "river") != null);
    try std.testing.expectEqualStrings("river", row.id);
    try std.testing.expect(std.mem.indexOf(u8, row.encoded, "River") != null);
    try std.testing.expect(infos.len >= 1);
    embedded.cursorDeinit(&cursor);
    allocator.free(body);
    allocator.free(listed.items[0]);
    listed.deinit();
    allocator.free(infos);
}

test "PF11 service head conflict was admitted and forbidden branch was not" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, std.testing.io, tmp.dir, "stage", options);
    defer embedded.close(&slot);
    var created: embedded.Mutation = undefined;
    embedded.create(&slot, documentWrite(2, 9, "{\"title\":\"No\"}"), &created);
    switch (created) {
        .rejected => |failure| try expectFailure(failure, .{
            .category = .conflict,
            .operation = .create,
            .diagnostic = .{ .static_name = "HeadConflict" },
            .no_effect = .yes,
            .attempt_admitted = .yes,
        }),
        else => return error.WrongDisposition,
    }
    var forbidden: embedded.Mutation = undefined;
    var wrong_branch = documentWrite(3, 0, "{\"title\":\"No\"}");
    wrong_branch.branch_id = 2;
    embedded.create(&slot, wrong_branch, &forbidden);
    switch (forbidden) {
        .rejected => |failure| try expectFailure(failure, .{
            .category = .invalid,
            .operation = .create,
            .diagnostic = .{ .static_name = "ForbiddenBranch" },
            .no_effect = .yes,
            .attempt_admitted = .no,
        }),
        else => return error.WrongDisposition,
    }
}

test "PF11 backup header limit is rejected before capture" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, std.testing.io, tmp.dir, "preheader", options);
    defer embedded.close(&slot);
    var out: embedded.BackupResult = undefined;
    embedded.backupCreate(&slot, std.testing.allocator, tmp.dir, "small.ruralbk", .{ .max_backup_bytes = rural.backup.header_size - 1 }, &out);
    switch (out) {
        .rejected => |failure| try expectFailure(failure, .{
            .category = .budget,
            .operation = .backup_create,
            .diagnostic = .{ .static_name = "BackupLimitExceeded" },
            .no_effect = .yes,
            .attempt_admitted = .no,
        }),
        else => return error.WrongDisposition,
    }
    embedded.backupCreate(&slot, std.testing.allocator, tmp.dir, "bad/name.ruralbk", .{ .max_backup_bytes = rural.backup.header_size - 1 }, &out);
    switch (out) {
        .rejected => |failure| try expectFailure(failure, .{
            .category = .invalid,
            .operation = .backup_create,
            .diagnostic = .{ .static_name = "InvalidPath" },
            .no_effect = .yes,
            .attempt_admitted = .no,
        }),
        else => return error.WrongDisposition,
    }
}

const ReasonAction = enum { create, replay, reject };
const ReasonSpec = struct {
    epoch: u64,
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
            .receipt_epoch = spec.epoch,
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
        .receipt_epoch = spec.epoch,
        .context = engine.currentContext(),
        .request_id = .{spec.id} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .logical_request_hash = .{spec.id} ** 32,
        .command = command,
    } };
}

fn bumpStaged(raw: *anyopaque) void {
    const staged: *?*state.Engine = @ptrCast(@alignCast(raw));
    staged.*.?.sequence += 1;
}

fn reasonMembers(specs: *[4]ReasonSpec) [4]group.Member {
    return .{
        .{ .payload = "", .context = &specs[0], .prepare = reasonPrepare },
        .{ .payload = "", .context = &specs[1], .prepare = reasonPrepare },
        .{ .payload = "fresh", .context = &specs[2], .prepare = reasonPrepare },
        .{ .payload = "", .context = &specs[3], .prepare = reasonPrepare },
    };
}

fn reasonSpecs(epoch: u64, staged: *?*state.Engine) [4]ReasonSpec {
    return .{
        .{ .epoch = epoch, .id = 1, .action = .replay, .staged = staged },
        .{ .epoch = epoch, .id = 9, .action = .reject, .staged = staged },
        .{ .epoch = epoch, .id = 2, .action = .create, .key = "fresh", .staged = staged },
        .{ .epoch = epoch, .id = 2, .action = .replay, .staged = staged },
    };
}

fn expectDiagnosticUnknown(actual: embedded.MemberOutcome, name: ?[:0]const u8) !void {
    switch (actual) {
        .unknown => |unknown| {
            try std.testing.expect(unknown.receipt == null);
            var expected: embedded.Failure = .{
                .category = .commit_unknown,
                .operation = .commit,
                .no_effect = .unproven,
                .attempt_admitted = .yes,
            };
            if (name) |value| expected.diagnostic.static_name = value;
            try expectFailure(unknown.failure, expected);
        },
        else => return error.WrongDisposition,
    }
}

fn expectReasonGroup(storage: [4]embedded.MemberOutcome, kept: state.Receipt, name: ?[:0]const u8) !void {
    switch (storage[0]) {
        .replayed => |receipt| try std.testing.expectEqual(kept, receipt),
        else => return error.ExpectedReplay,
    }
    switch (storage[1]) {
        .rejected => |failure| try expectFailure(failure, .{
            .category = .unknown,
            .operation = .transact_group,
            .diagnostic = .{ .static_name = "DomainRejected" },
            .no_effect = .yes,
            .attempt_admitted = .yes,
        }),
        else => return error.ExpectedRejected,
    }
    try expectDiagnosticUnknown(storage[2], name);
    try expectDiagnosticUnknown(storage[3], name);
}

test "PF11 group append unknown keeps the old receipt and reports the append reason" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    const io = faultIo(&vtable);
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, io, tmp.dir, "group-reason-append", options);
    defer embedded.close(&slot);
    var older = Spec{ .epoch = slot.namespace.receipt_epoch, .id = 1, .action = .create, .key = "old-record" };
    var first_storage: [1]embedded.MemberOutcome = undefined;
    var first: embedded.GroupResult = undefined;
    embedded.transactGroup(&slot, &.{.{ .payload = "kept", .context = &older, .prepare = prepare }}, null, &first_storage, &first);
    const kept = switch (first_storage[0]) {
        .committed => |receipt| receipt,
        else => return error.ExpectedCommit,
    };
    var staged: ?*state.Engine = null;
    var specs = reasonSpecs(kept.receipt_epoch, &staged);
    var members = reasonMembers(&specs);
    SyncFault.target = slot.database.backend.wal.journal.file.handle;
    defer SyncFault.reset();
    var storage: [4]embedded.MemberOutcome = undefined;
    var grouped: embedded.GroupResult = undefined;
    embedded.transactGroup(&slot, &members, null, &storage, &grouped);
    try std.testing.expect(grouped.batch == null);
    try expectReasonGroup(storage, kept, "AppendOutcomeUnknown");
    try std.testing.expectEqual(kept.sequence, (try statusOf(&slot)).sequence);
    try std.testing.expect((try statusOf(&slot)).recovery_required);
}

test "PF11 synthetic group mismatch unknown has an empty diagnostic" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, std.testing.allocator, std.testing.io, tmp.dir, "group-reason-mismatch", options);
    defer embedded.close(&slot);
    var older = Spec{ .epoch = slot.namespace.receipt_epoch, .id = 1, .action = .create, .key = "old-record" };
    var first_storage: [1]embedded.MemberOutcome = undefined;
    var first: embedded.GroupResult = undefined;
    embedded.transactGroup(&slot, &.{.{ .payload = "kept", .context = &older, .prepare = prepare }}, null, &first_storage, &first);
    const kept = switch (first_storage[0]) {
        .committed => |receipt| receipt,
        else => return error.ExpectedCommit,
    };
    var staged: ?*state.Engine = null;
    var specs = reasonSpecs(kept.receipt_epoch, &staged);
    var members = reasonMembers(&specs);
    const hook: rural.database.BeforeAppendHook = .{ .context = @ptrCast(&staged), .run = bumpStaged };
    var storage: [4]embedded.MemberOutcome = undefined;
    var grouped: embedded.GroupResult = undefined;
    embedded.transactGroup(&slot, &members, hook, &storage, &grouped);
    try std.testing.expect(grouped.batch == null);
    try expectReasonGroup(storage, kept, null);
    try std.testing.expectEqual(kept.sequence, (try statusOf(&slot)).sequence);
    try std.testing.expect((try statusOf(&slot)).recovery_required);
}

const AdmissionRacer = struct {
    slot: *embedded.Handle,
    start: *Io.Event,
    stop: *std.atomic.Value(bool),
    calls: *std.atomic.Value(usize),
    late_success: *std.atomic.Value(bool),
    bad: *std.atomic.Value(bool),
    fn run(self: *AdmissionRacer) void {
        self.start.waitUncancelable(std.testing.io);
        var saw_closed = false;
        for (0..32) |_| {
            if (self.stop.load(.acquire)) break;
            var out: embedded.Read(rural.database.Status) = undefined;
            embedded.status(self.slot, &out);
            _ = self.calls.fetchAdd(1, .release);
            switch (out) {
                .success => if (saw_closed) self.late_success.store(true, .release),
                .failure => |failure| {
                    if (failure.category == .closed and failure.attempt_admitted == .no) {
                        saw_closed = true;
                    } else self.bad.store(true, .release);
                },
            }
        }
    }
};

test "PF11 bounded concurrent status returns before the handle is reused" {
    // The host is not required to show the missing cross-thread synchronizes-with pair.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var debug: std.heap.DebugAllocator(.{ .thread_safe = true }) = .init;
    defer std.testing.expect(debug.deinit() == .ok) catch unreachable;
    const allocator = debug.allocator();
    var slot: embedded.Handle = undefined;
    try openSlot(&slot, allocator, std.testing.io, tmp.dir, "admission-race", options);
    var slot_open = true;
    errdefer if (slot_open) embedded.close(&slot);
    var start: Io.Event = .unset;
    var stop = std.atomic.Value(bool).init(false);
    var calls = std.atomic.Value(usize).init(0);
    var late_success = std.atomic.Value(bool).init(false);
    var bad = std.atomic.Value(bool).init(false);
    var racers = [_]AdmissionRacer{
        .{ .slot = &slot, .start = &start, .stop = &stop, .calls = &calls, .late_success = &late_success, .bad = &bad },
        .{ .slot = &slot, .start = &start, .stop = &stop, .calls = &calls, .late_success = &late_success, .bad = &bad },
        .{ .slot = &slot, .start = &start, .stop = &stop, .calls = &calls, .late_success = &late_success, .bad = &bad },
        .{ .slot = &slot, .start = &start, .stop = &stop, .calls = &calls, .late_success = &late_success, .bad = &bad },
    };
    var threads: [4]std.Thread = undefined;
    var started: usize = 0;
    var gate_open = false;
    errdefer {
        stop.store(true, .release);
        if (!gate_open) start.set(std.testing.io);
        for (threads[0..started]) |thread| thread.join();
    }
    for (&racers, 0..) |*racer, index| {
        threads[index] = try std.Thread.spawn(.{}, AdmissionRacer.run, .{racer});
        started += 1;
    }
    start.set(std.testing.io);
    gate_open = true;
    var spins: u32 = 0;
    while (calls.load(.acquire) < 4) {
        std.atomic.spinLoopHint();
        spins += 1;
        if (spins == 100_000_000) return error.CallersDidNotStart;
    }
    embedded.close(&slot);
    slot_open = false;
    stop.store(true, .release);
    for (threads[0..started]) |thread| thread.join();
    started = 0;
    try std.testing.expect(!late_success.load(.acquire));
    try std.testing.expect(!bad.load(.acquire));
    var after: embedded.Read(rural.database.Status) = undefined;
    embedded.status(&slot, &after);
    switch (after) {
        .failure => |failure| {
            try std.testing.expectEqual(embedded.Category.closed, failure.category);
            try std.testing.expectEqual(embedded.Fact.no, failure.attempt_admitted);
        },
        .success => return error.AdmittedAfterJoin,
    }
}
