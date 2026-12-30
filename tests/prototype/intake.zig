const std = @import("std");
const rural = @import("rural");
const intake = rural.intake;
const outbox = rural.outbox;

test "same-ID retries preserve total and a response loss keeps producer work" {
    var registry: intake.Sources.Registry = .{};
    try registry.add(.{ .source_id = "fixture", .island_id = "island-a" });
    var facts = intake.Intake.init(std.testing.allocator, &registry);
    defer facts.deinit();
    const event: intake.Event = .{ .source_id = "fixture", .event_id = "purchase-400", .metric = "revenue", .units = 400, .event_time_ms = 1 };
    _ = try facts.accept(event);
    _ = try facts.accept(event);
    try std.testing.expectEqual(@as(i64, 400), facts.total("revenue", "island-a"));
    var box = outbox.Outbox.init(std.testing.allocator);
    defer box.deinit();
    const id = "abcdef0123456789abcdef0123456789";
    try box.enqueue(id, "event-batch");
    // A response loss leaves the locally durable entry pending for same-ID retry.
    try std.testing.expectEqual(@as(usize, 1), box.pending.items.len);
}

const old_id = "00000000000000000000000000000001";
const new_id = "00000000000000000000000000000002";
const cap = 256 * 1024;
const Fault = struct {
    threadlocal var mode: enum { none, file_sync, directory_sync, rename, write } = .none;
    fn sync(raw: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        const directory = (file.stat(std.testing.io) catch return error.InputOutput).kind == .directory;
        if ((mode == .file_sync and !directory) or (mode == .directory_sync and directory)) return error.InputOutput;
        return std.testing.io.vtable.fileSync(raw, file);
    }
    fn rename(raw: ?*anyopaque, a: std.Io.Dir, x: []const u8, b: std.Io.Dir, y: []const u8) std.Io.Dir.RenameError!void {
        if (mode == .rename) return error.AccessDenied;
        return std.testing.io.vtable.dirRename(raw, a, x, b, y);
    }
    fn write(raw: ?*anyopaque, file: std.Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) std.Io.File.WritePositionalError!usize {
        if (mode == .write) {
            _ = try std.testing.io.vtable.fileWritePositional(raw, file, &.{}, &.{data[0][0..@min(7, data[0].len)]}, 1, offset);
            return error.InputOutput;
        }
        return std.testing.io.vtable.fileWritePositional(raw, file, header, data, splat, offset);
    }
};
fn expectSaved(dir: std.Io.Dir, id: []const u8) !void {
    var loaded = try outbox.Outbox.load(std.testing.allocator, std.testing.io, dir, "spool");
    defer loaded.deinit();
    try std.testing.expectEqual(@as(usize, 1), loaded.pending.items.len);
    try std.testing.expectEqualStrings(id, loaded.first().?.request_id);
    try std.testing.expectEqualStrings(if (std.mem.eql(u8, id, old_id)) "old" else "new", loaded.first().?.payload);
}
fn absent(dir: std.Io.Dir, name: []const u8) !void {
    if (dir.openFile(std.testing.io, name, .{})) |file| {
        file.close(std.testing.io);
        return error.UnexpectedFile;
    } else |err| try std.testing.expectEqual(error.FileNotFound, err);
}
test "outbox failed save preserves acknowledged spool and retry replaces it" {
    for ([_]@TypeOf(Fault.mode){ .file_sync, .write, .rename }) |mode| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var box = outbox.Outbox.init(std.testing.allocator);
        defer box.deinit();
        try box.enqueue(old_id, "old");
        try box.save(std.testing.io, tmp.dir, "spool");
        try box.acknowledge(old_id);
        try box.enqueue(new_id, "new");
        var table = std.testing.io.vtable.*;
        table.fileSync = Fault.sync;
        table.dirRename = Fault.rename;
        table.fileWritePositional = Fault.write;
        const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &table };
        defer Fault.mode = .none;
        Fault.mode = mode;
        try std.testing.expectError(if (mode == .rename) error.AccessDenied else error.InputOutput, box.save(io, tmp.dir, "spool"));
        try expectSaved(tmp.dir, old_id);
        try absent(tmp.dir, ".rural-outbox-staging-spool");
        Fault.mode = .none;
        try box.save(io, tmp.dir, "spool");
        try expectSaved(tmp.dir, new_id);
    }
}
test "outbox total encoded cap rejects before enqueue mutation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var box = outbox.Outbox.init(std.testing.allocator);
    defer box.deinit();
    const payload = try std.testing.allocator.alloc(u8, cap - 34);
    defer std.testing.allocator.free(payload);
    @memset(payload, 'x');
    try box.enqueue(old_id, payload);
    try box.save(std.testing.io, tmp.dir, "spool");
    var loaded = try outbox.Outbox.load(std.testing.allocator, std.testing.io, tmp.dir, "spool");
    defer loaded.deinit();
    try std.testing.expectEqualStrings(payload, loaded.first().?.payload);
    try std.testing.expectError(error.OutboxFull, box.enqueue(new_id, "x"));
    try std.testing.expectEqual(@as(usize, 1), box.pending.items.len);
    try std.testing.expectEqualStrings(old_id, box.first().?.request_id);
}
test "outbox rejects unterminated last line without serving prefix" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(std.testing.io, "spool", .{});
    defer file.close(std.testing.io);
    try file.writePositionalAll(std.testing.io, old_id ++ "\told\n" ++ new_id ++ "\tnew", 0);
    if (outbox.Outbox.load(std.testing.allocator, std.testing.io, tmp.dir, "spool")) |value| {
        var owned = value;
        owned.deinit();
        return error.AcceptedTornSpool;
    } else |err| try std.testing.expectEqual(error.CorruptOutbox, err);
}
test "outbox preserves preexisting staging" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var box = outbox.Outbox.init(std.testing.allocator);
    defer box.deinit();
    try box.enqueue(old_id, "old");
    const file = try tmp.dir.createFile(std.testing.io, ".rural-outbox-staging-spool", .{ .read = true });
    defer file.close(std.testing.io);
    try file.writePositionalAll(std.testing.io, "sentinel", 0);
    try std.testing.expectError(error.PathAlreadyExists, box.save(std.testing.io, tmp.dir, "spool"));
    var bytes: [8]u8 = undefined;
    _ = try file.readPositionalAll(std.testing.io, &bytes, 0);
    try std.testing.expectEqualStrings("sentinel", &bytes);
    try absent(tmp.dir, "spool");
}

test "outbox directory sync uncertainty preserves replacement" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var box = outbox.Outbox.init(std.testing.allocator);
    defer box.deinit();
    try box.enqueue(old_id, "old");
    try box.save(std.testing.io, tmp.dir, "spool");
    try box.acknowledge(old_id);
    try box.enqueue(new_id, "new");
    var table = std.testing.io.vtable.*;
    table.fileSync = Fault.sync;
    const io: std.Io = .{ .userdata = std.testing.io.userdata, .vtable = &table };
    Fault.mode = .directory_sync;
    defer Fault.mode = .none;
    try std.testing.expectError(error.SaveOutcomeUnknown, box.save(io, tmp.dir, "spool"));
    try expectSaved(tmp.dir, new_id);
    try absent(tmp.dir, ".rural-outbox-staging-spool");
    Fault.mode = .none;
    try box.save(io, tmp.dir, "spool");
    try expectSaved(tmp.dir, new_id);
    try box.acknowledge(new_id);
    try box.save(io, tmp.dir, "spool");
    var empty = try outbox.Outbox.load(std.testing.allocator, io, tmp.dir, "spool");
    defer empty.deinit();
    try std.testing.expect(empty.first() == null);
}
test "outbox one byte over cap rejects enqueue and save before disk changes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var box = outbox.Outbox.init(std.testing.allocator);
    defer box.deinit();
    try box.enqueue(old_id, "old");
    try box.save(std.testing.io, tmp.dir, "spool");
    const payload = try std.testing.allocator.alloc(u8, cap - 33);
    defer std.testing.allocator.free(payload);
    @memset(payload, 'x');
    var empty = outbox.Outbox.init(std.testing.allocator);
    defer empty.deinit();
    try std.testing.expectError(error.OutboxFull, empty.enqueue(new_id, payload));
    try std.testing.expect(empty.first() == null);
    // The public collection can be modified; save revalidates its encoded cap.
    const too_large = try std.testing.allocator.dupe(u8, payload);
    box.allocator.free(box.pending.items[0].payload);
    box.pending.items[0].payload = too_large;
    try std.testing.expectError(error.OutboxFull, box.save(std.testing.io, tmp.dir, "spool"));
    try expectSaved(tmp.dir, old_id);
    try absent(tmp.dir, ".rural-outbox-staging-spool");
    try empty.enqueue(new_id, payload[0 .. payload.len - 2]);
    try empty.save(std.testing.io, tmp.dir, "below");
    var below = try outbox.Outbox.load(std.testing.allocator, std.testing.io, tmp.dir, "below");
    defer below.deinit();
    try std.testing.expectEqualStrings(payload[0 .. payload.len - 2], below.first().?.payload);
}
test "outbox names cannot escape parent" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var box = outbox.Outbox.init(std.testing.failing_allocator);
    defer box.deinit();
    for ([_][]const u8{ "", ".", "..", "../spool", "/spool", "a/b", "a\\b", "a\x00b" }) |name| {
        try std.testing.expectError(error.InvalidPath, box.save(std.testing.io, tmp.dir, name));
        try std.testing.expectError(error.InvalidPath, outbox.Outbox.load(std.testing.failing_allocator, std.testing.io, tmp.dir, name));
    }
}

test "outbox oversized file rejected before allocation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(std.testing.io, "spool", .{});
    defer file.close(std.testing.io);
    try file.setLength(std.testing.io, cap + 1);
    try std.testing.expectError(error.OutboxFull, outbox.Outbox.load(std.testing.failing_allocator, std.testing.io, tmp.dir, "spool"));
}
