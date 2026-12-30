//! RU-05 local snapshot and log import. All paths refer to the same user's
//! local machine. The caller serializes imports. A snapshot runs on its
//! connection thread, with native locking only around the metadata cut.
const std = @import("std");
const abi = @import("../grove_abi.zig").legacy_server;
const engine = @import("legacy_engine.zig");
const frame = @import("../storage/store_frame.zig");
const fields = @import("../storage/store_payload.zig");
const listener = @import("listener.zig");
const Allocator = std.mem.Allocator;
const Reply = engine.Reply;
const Engine = engine.Engine;

pub fn importLog(a: Allocator, writer: *Engine, payload: []const u8) !Reply {
    var r = fields.Reader.init(payload);
    const node = try r.bytes();
    const records = try r.bytes();
    try r.finish();
    const out = try a.alloc(u8, 12);
    errdefer a.free(out);
    var mark: u64 = 0;
    const rc = abi.logImport(writer, node.ptr, node.len, records.ptr, records.len, &mark);
    if (rc == 12) return error.OutcomeUnknown;
    if (rc != 0) {
        var text: [fields.max_error_text]u8 = undefined;
        const n = @min(abi.lastError(writer, &text, text.len), text.len);
        const result = try refusal(a, @intCast(rc), text[0..n]);
        a.free(out);
        return result;
    }
    @memset(out[0..4], 0);
    std.mem.writeInt(u64, out[4..12], mark, .little);
    return .{ .code = 0, .payload = out };
}

fn validPath(path: []const u8) bool {
    return path.len > 0 and path.len <= 4096 and path[0] == '/' and std.mem.indexOfScalar(u8, path, 0) == null;
}

/// Never create a snapshot inside the source tree. Check by directory
/// identity so a parent symlink or volume case folding cannot hide ancestry.
fn outside(writer: *Engine, dest: []const u8) !void {
    const io = abi.engineIo(writer);
    const trimmed = std.mem.trimEnd(u8, dest, "/");
    const leaf = std.fs.path.basename(trimmed);
    if (leaf.len == 0 or std.mem.eql(u8, leaf, ".") or std.mem.eql(u8, leaf, "..")) return error.InvalidPath;
    const path = std.fs.path.dirname(trimmed) orelse return error.InvalidPath;
    var current = try std.Io.Dir.openDirAbsolute(io, path, .{});
    defer current.close(io);
    const source = try listener.identity(abi.dir(writer));
    if (current.statFile(io, leaf, .{ .follow_symlinks = false })) |st| {
        if (st.kind != .directory) return error.InvalidPath;
        const dir = try current.openDir(io, leaf, .{ .follow_symlinks = false });
        defer dir.close(io);
        if (std.meta.eql(try listener.identity(dir), source)) return error.InvalidPath;
    } else |err| if (err != error.FileNotFound) return err;
    var id = try listener.identity(current);
    for (0..4096) |_| {
        if (std.meta.eql(id, source)) return error.InvalidPath;
        const parent = try current.openDir(io, "..", .{});
        current.close(io);
        current = parent;
        const next = try listener.identity(parent);
        if (std.meta.eql(id, next)) return;
        id = next;
    }
    return error.InvalidPath;
}

pub const Cut = abi.SnapshotCut;

pub fn snapshot(a: Allocator, writer: *Engine, payload: []const u8) !Reply {
    return snapshotImpl(a, writer, payload, null);
}

/// Release the caller's turn exactly once if the native metadata cut is
/// complete. The snapshot pin is held during the remaining copy.
pub fn snapshotAfterCut(a: Allocator, writer: *Engine, payload: []const u8, cut: Cut) !Reply {
    return snapshotImpl(a, writer, payload, cut);
}

fn snapshotImpl(a: Allocator, writer: *Engine, payload: []const u8, cut: ?Cut) !Reply {
    var r = fields.Reader.init(payload);
    const dest = try r.bytes();
    const base = try r.bytes();
    const flags = try r.int(u32);
    try r.finish();
    if (flags > 1 or (flags == 0 and base.len != 0)) return refusal(a, 3, "InvalidFlags");
    if (!validPath(dest) or (flags == 1 and !validPath(base))) return refusal(a, 3, "InvalidPath");
    outside(writer, dest) catch |err| return refusal(a, abi.status(err), @errorName(err));
    const native = abi.copySnapshotAfterCut(writer, dest, if (flags == 1) base else null, cut) catch |err| {
        const code = abi.status(err);
        if (code == 12) return error.OutcomeUnknown;
        return refusal(a, code, @errorName(err));
    };
    defer abi.freeBuffer(native);
    if (native.len > frame.max_message_payload - 8) return refusal(a, 7, "AnswerTooLarge");
    const out = try a.alloc(u8, 8 + native.len);
    @memset(out[0..4], 0);
    std.mem.writeInt(u32, out[4..8], @intCast(native.len), .little);
    if (native.ptr) |data| @memcpy(out[8..], data[0..native.len]);
    return .{ .code = 0, .payload = out };
}

fn refusal(a: Allocator, code: u32, reason: []const u8) !Reply {
    const out = try a.alloc(u8, 4 + reason.len);
    std.mem.writeInt(u32, out[0..4], @intCast(reason.len), .little);
    @memcpy(out[4..], reason);
    return .{ .code = code, .payload = out };
}

const testing = std.testing;
const test_a = testing.allocator;
const test_io = testing.io;
const test_at = "2026-12-29T00:00:00Z";

fn snapshotPayload(dest: []const u8, buffer: []u8) ![]const u8 {
    var w = std.Io.Writer.fixed(buffer);
    try w.writeInt(u32, @intCast(dest.len), .little);
    try w.writeAll(dest);
    try w.writeInt(u32, 0, .little);
    try w.writeInt(u32, 0, .little);
    return w.buffered();
}

fn stageTestRow(writer: *Engine) i32 {
    var out: abi.Buffer = .{};
    defer abi.freeBuffer(out);
    var serial: u64 = 0;
    return abi.appendSoft(writer, "local", 5, "test", 4, test_at, test_at.len, "{}", 2, &out, &serial);
}

test "transaction legacy snapshot releases the pinned cut before copying and excludes a later append" {
    const Probe = struct {
        writer: *Engine,
        calls: usize = 0,
        pins: u32 = 0,
        unlocked: bool = false,
        append_status: i32 = -1,
        wait_status: i32 = -1,

        fn release(ctx: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls += 1;
            self.unlocked = self.writer.mutex.tryLock();
            if (!self.unlocked) return;
            self.pins = self.writer.snapshots;
            self.writer.mutex.unlock(abi.engineIo(self.writer));
            self.append_status = stageTestRow(self.writer);
            if (self.append_status == 0) self.wait_status = abi.logWait(self.writer, "local", 5, 2);
        }
    };
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buffer: [4096]u8 = undefined;
    const root = root_buffer[0..try tmp.dir.realPath(test_io, &root_buffer)];
    var source_buffer: [4096]u8 = undefined;
    const source = try std.fmt.bufPrint(&source_buffer, "{s}/source", .{root});
    var dest_buffer: [4096]u8 = undefined;
    const dest = try std.fmt.bufPrint(&dest_buffer, "{s}/snapshot", .{root});
    const writer = try abi.openV1(source, "local");
    defer abi.close(writer);
    try testing.expectEqual(0, stageTestRow(writer));
    var packet: [4108]u8 = undefined;
    const payload = try snapshotPayload(dest, &packet);
    var probe: Probe = .{ .writer = writer };
    const cut: Cut = .{ .context = &probe, .release = Probe.release };
    const saved = try snapshotAfterCut(test_a, writer, payload, cut);
    defer saved.deinit(test_a);
    try testing.expectEqual(0, saved.code);
    try testing.expectEqual(1, probe.calls);
    try testing.expect(probe.unlocked);
    try testing.expectEqual(1, probe.pins);
    try testing.expectEqual(0, probe.append_status);
    try testing.expectEqual(0, probe.wait_status);
    try testing.expectEqual(0, writer.snapshots);

    const copied = try abi.openV1(dest, "local");
    defer abi.close(copied);
    var mark: u64 = 0;
    try testing.expectEqual(0, abi.logDurable(copied, "local", 5, &mark));
    try testing.expectEqual(1, mark);
    try testing.expectEqual(0, abi.logDurable(writer, "local", 5, &mark));
    try testing.expectEqual(2, mark);

    const occupied = try snapshotAfterCut(test_a, writer, payload, cut);
    defer occupied.deinit(test_a);
    try testing.expectEqual(3, occupied.code);
    try testing.expectEqual(1, probe.calls);
}

test "transaction legacy snapshot reports post-cut errors without replacing another call's last error" {
    const Probe = struct {
        writer: *Engine,
        dest: []const u8,
        calls: usize = 0,
        planted: bool = false,

        fn release(ctx: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.calls += 1;
            const dir = std.Io.Dir.openDirAbsolute(test_io, self.dest, .{}) catch return;
            defer dir.close(test_io);
            dir.writeFile(test_io, .{ .sub_path = "LOCK", .data = "" }) catch return;
            self.planted = true;
            var mark: u64 = 0;
            _ = abi.logHead(self.writer, "/", 1, &mark);
        }
    };
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buffer: [4096]u8 = undefined;
    const root = root_buffer[0..try tmp.dir.realPath(test_io, &root_buffer)];
    var source_buffer: [4096]u8 = undefined;
    const source = try std.fmt.bufPrint(&source_buffer, "{s}/source", .{root});
    var dest_buffer: [4096]u8 = undefined;
    const dest = try std.fmt.bufPrint(&dest_buffer, "{s}/snapshot", .{root});
    const writer = try abi.openV1(source, "local");
    defer abi.close(writer);
    var packet: [4108]u8 = undefined;
    var probe: Probe = .{ .writer = writer, .dest = dest };
    const result = try snapshotAfterCut(test_a, writer, try snapshotPayload(dest, &packet), .{
        .context = &probe,
        .release = Probe.release,
    });
    defer result.deinit(test_a);
    try testing.expectEqual(1, probe.calls);
    try testing.expect(probe.planted);
    try testing.expectEqual(0, writer.snapshots);
    try testing.expectEqual(abi.status(error.PathAlreadyExists), result.code);
    var reader = fields.Reader.init(result.payload);
    try testing.expectEqualStrings("PathAlreadyExists", try reader.bytes());
    try reader.finish();
    var text: [fields.max_error_text]u8 = undefined;
    const size = abi.lastError(writer, &text, text.len);
    try testing.expectEqualStrings("InvalidNode", text[0..size]);
}
