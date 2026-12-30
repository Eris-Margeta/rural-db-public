//! (RK-2): sync errors in checkpoint publication and restore surface
//! as errors, proven by fault injection through the R-12 seam
//! (grove_fault_io.zig: Point.directory_sync, Action.sync_failure). Each test
//! also reopens the store and checks it is still correct.
const std = @import("std");
const t = std.testing;
const format = @import("grove_format.zig");
const checkpoint = @import("checkpoint.zig");
const backup = @import("backup.zig");
const restore = @import("restore.zig");
const faultio = @import("grove_fault_io.zig");
const database = @import("../engine/database.zig");
const state = @import("../engine/state.zig");
const Database = database.Database;

const options: database.Options = .{ .journal = .{ .max_payload = 65536, .max_log_bytes = 1048576 }, .state = .{ .max_receipts = 1024 } };
const max_backup = 1048576;

/// Fails every visit of `point`; counts the visits.
const SyncFailure = struct {
    point: format.FaultPoint,
    calls: usize = 0,

    fn visitHook(raw: *anyopaque, point: format.FaultPoint, _: u64) format.FaultAction {
        const self: *SyncFailure = @ptrCast(@alignCast(raw));
        if (point != self.point) return .proceed;
        self.calls += 1;
        return .sync_failure;
    }

    fn hook(self: *SyncFailure) format.FaultHook {
        return .{ .context = self, .visit = visitHook };
    }
};

fn put(db: *Database, id: u8, head: u64, key: []const u8, value: []const u8) !void {
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = head, .mutations = &.{.{ .put = .{ .key = key, .value = value } }} } };
    _ = try db.transact(db.store_id, .{ .receipt_epoch = 1, .context = (try db.status()).context, .request_id = .{id} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command });
}

fn expectValue(db: *Database, key: []const u8, want: []const u8) !void {
    var view = try db.snapshot(1, (try db.status()).context);
    defer view.deinit();
    try t.expectEqualStrings(want, view.get(key).?);
}

fn exists(dir: std.Io.Dir, name: []const u8) bool {
    dir.access(t.io, name, .{}) catch return false;
    return true;
}

test "sync error: checkpoint cleanup sync failure reports a durable publication with non-durable cleanup" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var db = try Database.open(t.allocator, t.io, tmp.dir, "store", options);
    var open = true;
    defer if (open) db.close();
    try put(&db, 1, 0, "k", "v1");
    _ = try db.publishCheckpoint("gen1");
    try put(&db, 2, 1, "k", "v2");
    _ = try db.publishCheckpoint("gen2");
    try put(&db, 3, 2, "k", "v3");

    // Generation 3 deletes generation 1 and then syncs the directory: fail that sync.
    var failure: SyncFailure = .{ .point = .directory_sync };
    var hook = failure.hook();
    db.checkpoint_fault.attach(format, &hook);
    var intended: ?checkpoint.Current = null;
    try t.expectError(error.CheckpointCleanupNotDurable, db.publishCheckpointReporting("gen3", &intended));
    db.checkpoint_fault = .{};
    try t.expectEqual(@as(usize, 1), failure.calls);
    // The publication itself is durable and is exactly this call's CURRENT.
    const want = intended orelse return error.TestExpectedIntendedCurrent;
    try t.expectEqual(@as(u64, 3), want.generation);

    db.close();
    open = false;
    const dir = try tmp.dir.openDir(t.io, "store", .{});
    defer dir.close(t.io);
    const selected = (try checkpoint.tryReadCurrent(t.allocator, t.io, dir)) orelse return error.TestExpectedCurrent;
    try t.expect(std.meta.eql(want, selected));
    // Generations 3 and 2 remain; generation 1 was unlinked (not durably).
    try t.expect(exists(dir, &checkpoint.generationName("checkpoint-", 3)));
    try t.expect(exists(dir, &checkpoint.generationName("checkpoint-", 2)));
    try t.expect(!exists(dir, &checkpoint.generationName("checkpoint-", 1)));

    db = try Database.open(t.allocator, t.io, tmp.dir, "store", options);
    open = true;
    try t.expectEqual(@as(u64, 3), (try db.status()).sequence);
    try expectValue(&db, "k", "v3");
    // The next publication redoes the cleanup and succeeds.
    try put(&db, 4, 3, "k", "v4");
    const next = try db.publishCheckpoint("gen4");
    try t.expectEqual(@as(u64, 4), next.identity.generation);
    try t.expect(!exists(dir, &checkpoint.generationName("checkpoint-", 2)));
}

test "sync error: restore staging sync failure fails the restore and leaves no destination" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    {
        var source = try Database.open(t.allocator, t.io, tmp.dir, "source", options);
        defer source.close();
        try put(&source, 1, 0, "k", "v1");
        _ = try backup.create(t.allocator, t.io, &source, tmp.dir, "capture.rural", .{ .max_backup_bytes = max_backup });
    }

    // The opt-in replay-copy removal syncs the staging directory: fail that sync.
    var failure: SyncFailure = .{ .point = .directory_sync };
    var hook = failure.hook();
    var fault: faultio.State = .{};
    fault.attach(format, &hook);
    const failed = restore.intoNewDirectoryWith(t.allocator, t.io, tmp.dir, "capture.rural", tmp.dir, "restored", options, max_backup, .{ .remove_replay_copy = true, .fault = faultio.link(&fault) });
    if (failed) |result| {
        var leaked = result;
        leaked.database.close();
        return error.TestExpectedError;
    } else |err| try t.expectEqual(error.InputOutput, err);
    try t.expectEqual(@as(usize, 1), failure.calls);
    // Nothing unsynced was published; the staging tree is gone.
    try t.expect(!exists(tmp.dir, "restored"));
    try t.expect(!exists(tmp.dir, ".rural-restore-staging-restored"));

    // The backup is untouched: the same restore without the fault succeeds.
    var result = try restore.intoNewDirectoryWith(t.allocator, t.io, tmp.dir, "capture.rural", tmp.dir, "restored", options, max_backup, .{ .remove_replay_copy = true });
    result.database.close();
    var reopened = try Database.open(t.allocator, t.io, tmp.dir, "restored", options);
    defer reopened.close();
    try t.expectEqual(@as(u64, 1), (try reopened.status()).sequence);
    try expectValue(&reopened, "k", "v1");
}
