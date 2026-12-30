//! Deferred per-store receipt/result table resident-memory observation.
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

test "rss evidence at 4096 table cap" {
    // Sample this process before opening the store and after the seed write.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var create_options = options;
    create_options.state.max_receipts = 4_096;
    const before = std.posix.getrusage(std.posix.rusage.SELF).maxrss;
    var db = try Database.open(std.heap.smp_allocator, std.testing.io, tmp.dir, "rss", create_options);
    defer db.close();
    _ = try put(&db, 1, 0, "seed");
    const after = std.posix.getrusage(std.posix.rusage.SELF).maxrss;
    std.debug.print(
        "rss4096 evidence: max_receipts={d} maxrss_before={d} maxrss_after={d} delta={d}\n",
        .{
            db.options.state.max_receipts,
            @as(u64, @intCast(before)),
            @as(u64, @intCast(after)),
            @as(u64, @intCast(after - before)),
        },
    );
    try std.testing.expectEqual(@as(usize, 4_096), db.options.state.max_receipts);
}
