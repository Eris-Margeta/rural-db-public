const std = @import("std");
const rural = @import("rural");
const Database = rural.database.Database;
const state = rural.state_engine;
const journal = rural.journal;
const fault_schedule = @import("io_fault_schedule");
const Io = std.Io;

const options: rural.database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };

fn request(db: *Database, id: u8, command: state.Command) !state.Request {
    return .{ .receipt_epoch = (try db.status()).receipt_epoch, .context = (try db.status()).context, .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command };
}

test "response loss retry returns the original durable receipt after restart" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "faults", options);
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "acknowledged", .value = "one" } }} } };
    const original = try db.transact(db.store_id, try request(&db, 25, command));
    try std.testing.expect(!original.replayed);
    db.close();

    var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "faults", options);
    defer reopened.close();
    const retry = try reopened.transact(reopened.store_id, try request(&reopened, 25, command));
    try std.testing.expect(retry.replayed);
    try std.testing.expectEqual(original.receipt, retry.receipt);
    var snapshot = try reopened.snapshot(1, (try reopened.status()).context);
    defer snapshot.deinit();
    try std.testing.expectEqualStrings("one", snapshot.get("acknowledged").?);
}

test "second owner is rejected and a clean restart retains committed data" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "owned", options);
    defer owner.close();
    try std.testing.expectError(error.AlreadyOwned, Database.open(std.testing.allocator, std.testing.io, tmp.dir, "owned", options));
    _ = try owner.transact(owner.store_id, try request(&owner, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "persisted", .value = "yes" } }} } }));
    owner.close();
    var restarted = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "owned", options);
    defer restarted.close();
    var snapshot = try restarted.snapshot(1, (try restarted.status()).context);
    defer snapshot.deinit();
    try std.testing.expectEqualStrings("yes", snapshot.get("persisted").?);
}

test "truncated durable journal fails closed before data is served" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "truncated", options);
    _ = try db.transact(db.store_id, try request(&db, 1, .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "record", .value = "value" } }} } }));
    db.close();
    var file = try tmp.dir.openFile(std.testing.io, "truncated/" ++ journal.file_name, .{ .mode = .read_write, .allow_directory = false });
    defer file.close(std.testing.io);
    const length = try file.length(std.testing.io);
    try file.setLength(std.testing.io, length - 1);
    try file.sync(std.testing.io);
    try std.testing.expectError(error.RecoveryRequired, Database.open(std.testing.allocator, std.testing.io, tmp.dir, "truncated", options));
}

const FaultIo = struct {
    target: Io.File.Handle,
    schedule: fault_schedule.Schedule,
    partial_then_error: bool = false,
    partial_written: bool = false,
    vtable: Io.VTable = std.testing.io.vtable.*,

    fn io(self: *FaultIo) Io {
        self.vtable.fileWritePositional = write;
        self.vtable.fileSync = sync;
        return .{ .userdata = self, .vtable = &self.vtable };
    }

    fn write(userdata: ?*anyopaque, file: Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) Io.File.WritePositionalError!usize {
        const self: *FaultIo = @ptrCast(@alignCast(userdata.?));
        if (file.handle == self.target and self.schedule.observe(.write)) {
            if (self.partial_then_error and !self.partial_written) {
                self.partial_written = true;
                if (data.len != 0 and data[0].len != 0) {
                    _ = try std.testing.io.vtable.fileWritePositional(std.testing.io.userdata, file, &.{}, &.{data[0][0..1]}, 1, offset);
                }
            }
            return error.InputOutput;
        }
        return std.testing.io.vtable.fileWritePositional(std.testing.io.userdata, file, header, data, splat, offset);
    }

    fn sync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        const self: *FaultIo = @ptrCast(@alignCast(userdata.?));
        if (file.handle == self.target and self.schedule.observe(.sync)) {
            // The sync reaches the OS, then the response is lost.
            try std.testing.io.vtable.fileSync(std.testing.io.userdata, file);
            return error.InputOutput;
        }
        return std.testing.io.vtable.fileSync(std.testing.io.userdata, file);
    }
};

test "real profile partial append preserves recovery refusal and diagnostic bytes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "partial", options);
    const file_handle = db.backend.wal.journal.file.handle;
    var injected: FaultIo = .{
        .target = file_handle,
        .schedule = .{ .operation = .write, .policy = .once },
        .partial_then_error = true,
    };
    db.io = injected.io();
    db.backend.wal.journal.io = db.io;
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "record", .value = "value" } }} } };
    try std.testing.expectError(error.AppendOutcomeUnknown, db.transact(db.store_id, try request(&db, 41, command)));
    try std.testing.expect(injected.partial_written);
    db.close();

    const profile = try tmp.dir.openDir(std.testing.io, "partial", .{});
    defer profile.close(std.testing.io);
    const journal_file = try profile.openFile(std.testing.io, journal.file_name, .{});
    defer journal_file.close(std.testing.io);
    const damaged_len = try journal_file.length(std.testing.io);
    try std.testing.expect(damaged_len > journal.file_header_size);
    try std.testing.expectError(error.RecoveryRequired, Database.open(std.testing.allocator, std.testing.io, tmp.dir, "partial", options));
    try std.testing.expectEqual(damaged_len, try journal_file.length(std.testing.io));
}

test "successful sync with lost response recovers the same receipt after restart" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "lost", options);
    const file_handle = db.backend.wal.journal.file.handle;
    var injected: FaultIo = .{ .target = file_handle, .schedule = .{ .operation = .sync, .policy = .once } };
    db.io = injected.io();
    db.backend.wal.journal.io = db.io;
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "durable", .value = "yes" } }} } };
    const req = try request(&db, 52, command);
    try std.testing.expectError(error.AppendOutcomeUnknown, db.transact(db.store_id, req));
    try std.testing.expect(injected.schedule.fired);
    db.close();

    var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "lost", options);
    defer reopened.close();
    const result = try reopened.transact(reopened.store_id, req);
    try std.testing.expect(result.replayed);
    try std.testing.expectEqual(@as(u64, 1), result.receipt.sequence);
}
