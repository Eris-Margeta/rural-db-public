//! Per-store receipt/result table sizing.
const std = @import("std");
const rural = @import("rural");
const Database = rural.database.Database;
const state = rural.state_engine;

const options: rural.database.Options = .{
    .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 },
};

fn put(db: *Database, id: u8, head: u64, value: []const u8) !rural.database.CommitResult {
    const command: state.Command = .{ .batch = .{
        .branch_id = 1,
        .expected_head = head,
        .mutations = &.{.{ .put = .{ .key = "record", .value = value } }},
    } };
    const status = try db.status();
    return db.transact(status.store_id, .{
        .receipt_epoch = status.receipt_epoch,
        .context = status.context,
        .request_id = .{id} ** 16,
        .request_hash = state.Engine.hashCommand(command),
        .command = command,
    });
}

test "store created with 4096 reopens with 4096 under default options" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var create_options = options;
    create_options.state.max_receipts = 4_096;
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "sized", create_options);
    try std.testing.expectEqual(@as(usize, 4_096), db.options.state.max_receipts);
    try std.testing.expectEqual(@as(usize, 4_096), db.backend.wal.engine.limits.max_receipts);
    _ = try put(&db, 1, 0, "v1");
    db.close();

    var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "sized", options);
    defer reopened.close();
    try std.testing.expectEqual(@as(usize, 4_096), reopened.options.state.max_receipts);
    try std.testing.expectEqual(@as(usize, 4_096), reopened.backend.wal.engine.limits.max_receipts);
    try std.testing.expectEqual(@as(u64, 1), (try reopened.status()).sequence);
}

test "checkpoint of a 4096-cap store imports under the persisted cap" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var create_options = options;
    create_options.state.max_receipts = 4_096;
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "ckpt", create_options);
    _ = try put(&db, 1, 0, "pinned");
    const published = try db.publishCheckpoint("sized1");
    try std.testing.expectEqual(@as(u64, 1), published.identity.generation);
    db.close();

    var reopened = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "ckpt", options);
    defer reopened.close();
    try std.testing.expectEqual(@as(usize, 4_096), reopened.options.state.max_receipts);
    try std.testing.expectEqual(@as(usize, 4_096), reopened.backend.wal.engine.limits.max_receipts);
    try std.testing.expectEqual(@as(u64, 1), (try reopened.status()).sequence);
    var snap = try reopened.snapshot(1, (try reopened.status()).context);
    defer snap.deinit();
    try std.testing.expectEqualStrings("pinned", snap.get("record").?);
}

test "store table cap out of range is refused at create" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var low = options;
    low.state.max_receipts = 1_023;
    try std.testing.expectError(error.InvalidLimits, Database.open(std.testing.allocator, std.testing.io, tmp.dir, "low", low));
    var high = options;
    high.state.max_receipts = 1_000_001;
    try std.testing.expectError(error.InvalidLimits, Database.open(std.testing.allocator, std.testing.io, tmp.dir, "high", high));
}

test "seeded small store retains its durable table cap" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var create_options = options;
    create_options.state.max_receipts = 4_096;
    var db = try Database.open(std.heap.smp_allocator, std.testing.io, tmp.dir, "rss", create_options);
    defer db.close();
    _ = try put(&db, 1, 0, "seed");
    try std.testing.expectEqual(@as(usize, 4_096), db.options.state.max_receipts);
}

test "backup restore preserves 4096 table.limits under default options" {
    const backup = rural.backup;
    const restore = rural.restore;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var create_options = options;
    create_options.state.max_receipts = 4_096;
    create_options.state.max_records_per_branch = 4_096;
    var source = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "bk-source", create_options);
    _ = try put(&source, 1, 0, "kept");
    try std.testing.expectEqual(@as(usize, 4_096), source.backend.wal.engine.limits.max_receipts);
    _ = try backup.create(std.testing.allocator, std.testing.io, &source, tmp.dir, "sized.rural", .{ .max_backup_bytes = 1024 * 1024 });
    source.close();

    var restored = try restore.intoNewDirectory(
        std.testing.allocator,
        std.testing.io,
        tmp.dir,
        "sized.rural",
        "bk-restored",
        options,
        1024 * 1024,
    );
    defer restored.database.close();
    try std.testing.expectEqual(@as(usize, 4_096), restored.manifest.max_receipts);
    try std.testing.expectEqual(@as(usize, 4_096), restored.database.options.state.max_receipts);
    try std.testing.expectEqual(@as(usize, 4_096), restored.database.backend.wal.engine.limits.max_receipts);
    var snap = try restored.database.snapshot(1, (try restored.database.status()).context);
    defer snap.deinit();
    try std.testing.expectEqualStrings("kept", snap.get("record").?);
}

fn refusedOpen(dir: std.Io.Dir, name: []const u8, expected: ?anyerror) !void {
    if (Database.open(std.testing.allocator, std.testing.io, dir, name, options)) |value| { var accepted = value; accepted.close(); return error.ExpectedStoreRefusal; } else |err| { if (expected) |e| try std.testing.expectEqual(e, err); }
}
fn retainedJournal(dir: std.Io.Dir, before: []const u8) !void {
    const after = try dir.readFileAlloc(std.testing.io, "source/journal.log", std.testing.allocator, .limited(1024 * 1024)); defer std.testing.allocator.free(after);
    try std.testing.expectEqualSlices(u8, before, after);
}
test "missing persisted limits refuse existing store without adopting caller cap" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options); _ = try put(&db, 1, 0, "kept"); db.close();
    const before = try tmp.dir.readFileAlloc(std.testing.io, "source/journal.log", std.testing.allocator, .limited(1024 * 1024)); defer std.testing.allocator.free(before);
    try tmp.dir.deleteFile(std.testing.io, "source/table.limits");
    try refusedOpen(tmp.dir, "source", error.MissingStoreLimits);
    try retainedJournal(tmp.dir, before);
    try std.testing.expectError(error.FileNotFound, tmp.dir.openFile(std.testing.io, "source/table.limits", .{}));
}
test "limits sidecar rejects short and trailing bytes without journal changes" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options); _ = try put(&db, 1, 0, "kept"); db.close();
    const before = try tmp.dir.readFileAlloc(std.testing.io, "source/journal.log", std.testing.allocator, .limited(1024 * 1024)); defer std.testing.allocator.free(before);
    const original = try tmp.dir.readFileAlloc(std.testing.io, "source/table.limits", std.testing.allocator, .limited(64)); defer std.testing.allocator.free(original);
    const extended = try std.mem.concat(std.testing.allocator, u8, &.{original, "x"}); defer std.testing.allocator.free(extended);
    for ([_][]const u8{original[0..15], extended}) |bytes| {
        try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "source/table.limits", .data = bytes });
        try refusedOpen(tmp.dir, "source", error.InvalidStoreLimits); try retainedJournal(tmp.dir, before);
        const after = try tmp.dir.readFileAlloc(std.testing.io, "source/table.limits", std.testing.allocator, .limited(64)); defer std.testing.allocator.free(after); try std.testing.expectEqualSlices(u8, bytes, after);
    }
}
test "limits sidecar refuses symlink and directory rather than importing external caps" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var db = try Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", options); _ = try put(&db, 1, 0, "kept"); db.close();
    const before = try tmp.dir.readFileAlloc(std.testing.io, "source/journal.log", std.testing.allocator, .limited(1024 * 1024)); defer std.testing.allocator.free(before);
    const original = try tmp.dir.readFileAlloc(std.testing.io, "source/table.limits", std.testing.allocator, .limited(64)); defer std.testing.allocator.free(original);
    try tmp.dir.writeFile(std.testing.io, .{ .sub_path = "external-limits", .data = original });
    try tmp.dir.deleteFile(std.testing.io, "source/table.limits");
    try tmp.dir.symLink(std.testing.io, "../external-limits", "source/table.limits", .{});
    try refusedOpen(tmp.dir, "source", null); try retainedJournal(tmp.dir, before);
    const external = try tmp.dir.readFileAlloc(std.testing.io, "external-limits", std.testing.allocator, .limited(64)); defer std.testing.allocator.free(external); try std.testing.expectEqualSlices(u8, original, external);
    try tmp.dir.deleteFile(std.testing.io, "source/table.limits"); try tmp.dir.createDir(std.testing.io, "source/table.limits", .fromMode(0o700));
    try refusedOpen(tmp.dir, "source", null); try retainedJournal(tmp.dir, before);
}
