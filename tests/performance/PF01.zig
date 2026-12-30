const std = @import("std");
const driver = @import("performance_driver");
const rural = @import("rural");

test "PF01 WAL CRUD verifies reopen and immutable retries outside service clocks" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const result = try driver.run(std.testing.allocator, std.testing.io, tmp.dir, "probe");
    try std.testing.expectEqualStrings("rural-native-result/2", result.format);
    try std.testing.expectEqualStrings("rural-measurement/2", result.measurement);
    try std.testing.expectEqualStrings("bench/one|value=1|create,get,delete", result.fixture_descriptor);
    try std.testing.expect(result.verified);
    try std.testing.expect(result.create_ns > 0 and result.get_ns > 0 and result.delete_ns > 0);
    // Independently inspect the final recovered store, rather than trusting verified.
    {
        var db = try rural.database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "probe", .{
            .journal = .{ .max_payload = 256 * 1024, .max_log_bytes = 4 * 1024 * 1024 },
        });
        defer db.close();
        const status = try db.status();
        try std.testing.expectEqual(@as(u64, 2), status.sequence);
        try std.testing.expectEqual(@as(usize, 2), status.receipts);
        try std.testing.expectEqual(@as(u64, 2), (try db.branchInfo(1, status.context)).head);
        var service = rural.service_wiring.LocalDocumentService.init(std.testing.allocator, &db);
        const absent = try service.get(1, "bench", "one");
        defer if (absent) |value| std.testing.allocator.free(value);
        try std.testing.expect(absent == null);
    }
    const before = try tmp.dir.readFileAlloc(std.testing.io, "probe/journal.log", std.testing.allocator, .limited(4 * 1024 * 1024));
    defer std.testing.allocator.free(before);
    try std.testing.expectError(error.PathAlreadyExists, driver.run(std.testing.allocator, std.testing.io, tmp.dir, "probe"));
    const after = try tmp.dir.readFileAlloc(std.testing.io, "probe/journal.log", std.testing.allocator, .limited(4 * 1024 * 1024));
    defer std.testing.allocator.free(after);
    try std.testing.expectEqualSlices(u8, before, after);
}

const NativeInventory = struct {
    const Entry = struct { name: [96]u8 = undefined, len: usize, digest: [32]u8 };
    entries: [18]Entry = undefined,
    count: usize = 0,
    fn capture(dir: std.Io.Dir) !NativeInventory {
        var result: NativeInventory = .{};
        var iterator = dir.iterate();
        while (try iterator.next(std.testing.io)) |entry| {
            if (result.count == result.entries.len or entry.name.len > 96) return error.InventoryCapacity;
            const bytes = try dir.readFileAlloc(std.testing.io, entry.name, std.testing.allocator, .limited(256 * 1024));
            defer std.testing.allocator.free(bytes);
            var saved: Entry = .{ .len = entry.name.len, .digest = undefined };
            @memcpy(saved.name[0..saved.len], entry.name);
            std.crypto.hash.sha2.Sha256.hash(bytes, &saved.digest, .{});
            result.entries[result.count] = saved;
            result.count += 1;
        }
        return result;
    }
    fn expectSame(self: NativeInventory, after: NativeInventory) !void {
        try std.testing.expectEqual(self.count, after.count);
        for (self.entries[0..self.count]) |before| {
            var found = false;
            for (after.entries[0..after.count]) |later| {
                if (std.mem.eql(u8, before.name[0..before.len], later.name[0..later.len])) {
                    try std.testing.expectEqual(before.digest, later.digest);
                    found = true;
                }
            }
            try std.testing.expect(found);
        }
    }
};

test "PF01 paged kernel profile survives reopen with immutable receipts and child refusal" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const result = try driver.runNative(std.testing.allocator, std.testing.io, tmp.dir, "paged");
    try std.testing.expectEqualStrings("rural-native-kernel-result/1", result.format);
    try std.testing.expectEqualStrings("native_paged_kernel_call", result.boundary);
    try std.testing.expectEqualStrings("bench/one|value=1|batch-create,native-read,batch-delete|reopen", result.fixture_descriptor);
    try std.testing.expect(result.verified);
    try std.testing.expect(result.create_ns > 0 and result.get_ns > 0 and result.delete_ns > 0);
    {
        var db = try rural.database.Database.openNative(std.testing.allocator, std.testing.io, tmp.dir, "paged", .{
            .mode = .existing, .store_id = .{31} ** 16, .incarnation = .{32} ** 16, .receipt_cap = 16,
            .limits = .{ .max_records = 16, .max_file_bytes = 256 * 1024, .max_read_bytes = 1024 * 1024, .max_write_bytes = 256 * 1024 },
            .max_total_read_bytes = 64 * 1024 * 1024, .max_total_write_bytes = 16 * 1024 * 1024,
        });
        defer db.close();
        const status = try db.status();
        try std.testing.expectEqual([_]u8{32} ** 16, status.store_id);
        try std.testing.expectEqual(@as(u64, 1), status.receipt_epoch);
        try std.testing.expectEqual(@as(u64, 2), status.sequence);
        try std.testing.expectEqual(@as(usize, 2), status.receipts);
        try std.testing.expectEqual(@as(u64, 2), (try db.branchInfo(1, status.context)).head);
        var handle = try db.nativeRead(1);
        defer handle.deinit();
        var buffer: [8192]u8 = undefined;
        const source: rural.read_view.Source = .{ .disk = &handle.view };
        try std.testing.expect(try source.getInto("bench/one", &buffer, null) == null);
    }
    const dir = try tmp.dir.openDir(std.testing.io, "paged", .{ .iterate = true });
    defer dir.close(std.testing.io);
    const before = try NativeInventory.capture(dir);
    try std.testing.expectError(error.PathAlreadyExists, driver.runNative(std.testing.allocator, std.testing.io, tmp.dir, "paged"));
    try before.expectSame(try NativeInventory.capture(dir));
}
