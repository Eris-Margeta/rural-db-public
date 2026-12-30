const std = @import("std");
const rural = @import("rural");
const io = std.testing.io;
const a = std.testing.allocator;
const incarnation = [_]u8{2} ** 16;

const PublishUnknown = struct {
    var armed: bool = false;
    var token: u8 = 0;
    fn inject(_: *anyopaque, point: rural.native_backend.PublicationPoint) anyerror!void {
        if (armed and point == .after_replace_before_directory_sync) return error.InjectedPublication;
    }
};
const FenceSync = struct {
    var count: usize = 0;
    var fail_at: ?usize = null;
    var kinds: [3]std.Io.File.Kind = undefined;
    var sizes: [3]u64 = undefined;
    var selected_size: u64 = 0;
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        const stat = file.stat(io) catch return error.InputOutput;
        count += 1;
        if (count <= 3) { kinds[count - 1] = stat.kind; sizes[count - 1] = stat.size; }
        if (fail_at == count) return error.InputOutput;
        return io.vtable.fileSync(userdata, file);
    }
    fn reset(failure: ?usize) void { count = 0; fail_at = failure; }
    fn ordered() !void {
        try std.testing.expectEqual(@as(usize, 3), count);
        try std.testing.expectEqual(std.Io.File.Kind.file, kinds[0]);
        try std.testing.expectEqual(std.Io.File.Kind.file, kinds[1]);
        try std.testing.expectEqual(std.Io.File.Kind.directory, kinds[2]);
        try std.testing.expectEqual(selected_size, sizes[0]);
        try std.testing.expectEqual(@as(u64, 256), sizes[1]);
    }
};
const SavedFile = struct { name: [96]u8 = undefined, len: usize, size: u64, hash: [32]u8 };
const Inventory = struct {
    files: [18]SavedFile = undefined,
    count: usize = 0,
    fn capture(dir: std.Io.Dir) !Inventory {
        var saved: Inventory = .{};
        var entries = dir.iterate();
        while (try entries.next(io)) |entry| {
            if (std.mem.eql(u8, entry.name, "owner.lock")) continue;
            if (saved.count == saved.files.len or entry.name.len > 96) return error.InvalidInventory;
            const file = try dir.openFile(io, entry.name, .{ .follow_symlinks = false });
            defer file.close(io);
            const stat = try file.stat(io);
            var hash = std.crypto.hash.sha2.Sha256.init(.{});
            var offset: u64 = 0;
            var buffer: [4096]u8 = undefined;
            while (offset < stat.size) {
                const n = try file.readPositionalAll(io, buffer[0..@intCast(@min(buffer.len, stat.size - offset))], offset);
                if (n == 0) return error.InvalidInventory;
                hash.update(buffer[0..n]); offset += n;
            }
            var item: SavedFile = .{ .len = entry.name.len, .size = stat.size, .hash = undefined };
            @memcpy(item.name[0..item.len], entry.name); hash.final(&item.hash);
            saved.files[saved.count] = item; saved.count += 1;
        }
        return saved;
    }
    fn unchanged(self: Inventory, dir: std.Io.Dir) !void {
        const after = try capture(dir);
        try std.testing.expectEqual(self.count, after.count);
        for (self.files[0..self.count]) |before| {
            var found = false;
            for (after.files[0..after.count]) |later| {
                if (std.mem.eql(u8, before.name[0..before.len], later.name[0..later.len])) {
                    found = true;
                    try std.testing.expectEqual(before.size, later.size);
                    try std.testing.expectEqual(before.hash, later.hash);
                }
            }
            try std.testing.expect(found);
        }
    }
};

test "native publication-unknown reopen requires selected CURRENT directory sync fence" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    try tmp.dir.createDir(io, "native", .fromMode(0o700));
    var options: rural.native_backend.Options = .{
        .mode = .create, .store_id = .{1} ** 16, .incarnation = incarnation,
        .receipt_cap = 64,
        .limits = .{ .max_records = 16, .max_file_bytes = 256 * 1024, .max_read_bytes = 1024 * 1024, .max_write_bytes = 256 * 1024 },
        .max_total_read_bytes = 64 * 1024 * 1024,
        .max_total_write_bytes = 32 * 1024 * 1024,
        .publication_fault = .{ .context = &PublishUnknown.token, .inject = PublishUnknown.inject },
    };
    PublishUnknown.armed = false;
    var db = try rural.database.Database.openNative(a, io, tmp.dir, "native", options);
    var live = true; defer if (live) db.close();
    const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0,
        .mutations = &.{.{ .create = .{ .key = "original", .value = "value" } }} } };
    const request: rural.state_engine.Request = .{ .receipt_epoch = 1, .context = (try db.status()).context,
        .request_id = .{3} ** 16, .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command };
    PublishUnknown.armed = true;
    try std.testing.expectError(error.PublicationUnknown, db.transact(incarnation, request));
    try db.closeChecked(); live = false;
    PublishUnknown.armed = false; options.mode = .existing; options.publication_fault = null;
    const directory = try tmp.dir.openDir(io, "native", .{ .iterate = true }); defer directory.close(io);
    const saved = try Inventory.capture(directory);
    // Prove the narrow fixture admits ordinary recovery before fault probes.
    db = try rural.database.Database.openNative(a, io, tmp.dir, "native", options); live = true;
    try std.testing.expectEqual(@as(u64, 1), (try db.status()).sequence);
    try db.closeChecked(); live = false;
    try saved.unchanged(directory);
    const current = try directory.openFile(io, "CURRENT", .{ .follow_symlinks = false });
    defer current.close(io);
    var current_bytes: [256]u8 = undefined;
    try std.testing.expectEqual(current_bytes.len, try current.readPositionalAll(io, &current_bytes, 0));
    FenceSync.selected_size = (try rural.paged_manifest.decode(&current_bytes)).file_bytes;
    var vtable = io.vtable.*; vtable.fileSync = FenceSync.sync;
    const observed: std.Io = .{ .userdata = io.userdata, .vtable = &vtable };
    for (1..4) |failure| {
        FenceSync.reset(failure);
        if (rural.database.Database.openNative(a, observed, tmp.dir, "native", options)) |opened| {
            var unexpected = opened;
            try unexpected.closeChecked();
            return error.MissingRecoveryFence;
        } else |err| try std.testing.expectEqual(error.InputOutput, err);
        try std.testing.expectEqual(failure, FenceSync.count);
        try saved.unchanged(directory);
        FenceSync.reset(null);
        db = try rural.database.Database.openNative(a, observed, tmp.dir, "native", options); live = true;
        try FenceSync.ordered();
        const before = try db.status();
        try std.testing.expectEqual(@as(u64, 1), before.sequence);
        try std.testing.expectEqual(@as(usize, 1), before.receipts);
        const original = (try db.receipt(incarnation, 1, request.request_id, before.context)).?;
        const retry = try db.transact(incarnation, request);
        try std.testing.expect(retry.replayed);
        try std.testing.expectEqual(original, retry.receipt);
        try std.testing.expectEqual(@as(u64, 1), retry.receipt.head);
        const after = try db.status();
        try std.testing.expectEqual(before.sequence, after.sequence);
        try std.testing.expectEqual(before.receipts, after.receipts);
        try db.closeChecked(); live = false;
        try saved.unchanged(directory);
    }
}
