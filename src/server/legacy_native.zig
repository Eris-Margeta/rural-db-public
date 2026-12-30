//! Optional socket backend for the ordinary C handles. All foreign memory
//! is borrowed only for the duration of a call. A resumed answer stays
//! owned here until the identical operation collects it in new output slots.
const std = @import("std");
const abi = @import("../grove_abi.zig").legacy_server;
const legacy = @import("legacy_client.zig");
const fields = @import("legacy_c_fields.zig");
const frame = @import("../storage/store_frame.zig");
const wire = @import("../storage/store_payload.zig");
const a = std.heap.smp_allocator;
const Io = std.Io;
const Id = legacy.Id;
const Engine = abi.Handle;
const Put = abi.Stream;
const Buf = abi.Buffer;
const Op = frame.Operation;
const Answer = legacy.Answer;

// Two different sockets can both issue cursor 1. The public C API only
// carries a number, so translate it to a process-unique local generation.
var last_cursor = std.atomic.Value(u64).init(0);
fn freshCursor() !u64 {
    var previous = last_cursor.load(.monotonic);
    while (previous != std.math.maxInt(u64)) {
        previous = last_cursor.cmpxchgWeak(previous, previous + 1, .monotonic, .monotonic) orelse return previous + 1;
    }
    return error.LimitExceeded;
}

const Saved = struct {
    op: Op,
    bytes: []u8,
    answer: Answer,

    fn deinit(s: *Saved) void {
        a.free(s.bytes);
        s.answer.deinit();
    }
};

pub const Remote = struct {
    client: legacy.Client,
    xdg: ?[]u8,
    saved: ?Saved = null,
    cursor: ?legacy.Cursor = null,
    token: u64 = 0,
    /// The C wait signature has no life. Never reinterpret a previously
    /// issued number on a new life, even if a fresh row has that number.
    waits: std.AutoHashMapUnmanaged([32]u8, Waits) = .empty,
    const Waits = struct { old: u64 = 0, current: u64 = 0 };

    fn collect(r: *Remote, op: Op, raw: []const u8) !?Answer {
        const saved = r.saved orelse return null;
        if (saved.op != op or !std.mem.eql(u8, saved.bytes, raw)) return error.RequestPending;
        a.free(saved.bytes);
        r.saved = null;
        return saved.answer;
    }

    fn call(r: *Remote, op: Op, raw: []const u8) !Answer {
        if (try r.collect(op, raw)) |saved| return saved;
        return r.client.call(op, raw);
    }

    fn scan(r: *Remote, raw: []u8) !Answer {
        if (try r.collect(.scan, raw)) |saved| return saved;
        const tail = raw[raw.len - 8 ..][0..8];
        const token = std.mem.readInt(u64, tail, .little);
        if (token == 0) return r.client.call(.scan, raw);
        const cursor = r.cursor orelse return error.ScanChanged;
        if (token != r.token) return error.ScanChanged;
        std.mem.writeInt(u64, tail, cursor.server_number, .little);
        defer std.mem.writeInt(u64, tail, token, .little);
        return r.client.nextPage(raw, cursor);
    }

    fn checkWait(r: *Remote, op: Op, raw: []const u8) !?[32]u8 {
        if (op != .log_append_soft and op != .log_wait) return null;
        var src = wire.Reader.init(raw);
        const node = try src.bytes();
        if (node.len > 32 or std.mem.indexOfScalar(u8, node, 0) != null) return null;
        var key: [32]u8 = @splat(0);
        @memcpy(key[0..node.len], node);
        if (op == .log_append_soft) {
            try r.waits.ensureUnusedCapacity(a, 1);
            return key;
        }
        const seq = try src.int(u64);
        if (r.waits.get(key)) |floor| if (seq != 0 and seq <= floor.old) return error.OtherLife;
        return null;
    }
};

fn status(err: anyerror) i32 {
    return switch (err) {
        error.ServerGone, error.ClientForgotten, error.OutcomeUnknown, error.OtherLife, error.RequestInDoubt => 12,
        error.ClientIdTaken, error.WrongStore, error.PeerRefused => 11,
        error.HelloExpected, error.NumberOutOfOrder, error.Malformed, error.UnknownStream, error.SocketPathTooLong => 3,
        error.RequestTooLarge, error.AnswerTooLarge, error.TooManyClients, error.ServerMemoryFull => 7,
        error.VersionUnsupported => 8,
        else => @intCast(abi.status(err)),
    };
}
fn fail(e: *Engine, err: anyerror) i32 {
    return setError(e, status(err), @errorName(err));
}
fn setError(e: *Engine, rc: i32, text: []const u8) i32 {
    e.last_error_len = @min(text.len, e.last_error.len);
    @memcpy(e.last_error[0..e.last_error_len], text[0..e.last_error_len]);
    return rc;
}
fn resultCode(e: *Engine, reply: Answer) i32 {
    if (reply.code() == 0) return 0;
    return setError(e, @intCast(reply.code()), reply.reason());
}
fn slice(ptr: ?[*]const u8, len: usize, limit: usize) ![]const u8 {
    if (len > limit) return error.RequestTooLarge;
    if (len == 0) return "";
    return (ptr orelse return error.InvalidPath)[0..len];
}

pub fn connect(path: ?[*]const u8, len: usize, client_id: ?*const Id, flags: u32, out: *?*Engine) callconv(.c) i32 {
    var opened: ?*Engine = null;
    defer out.* = opened;
    if (flags != 0) return 3;
    const root = slice(path, len, 4096) catch return 3;
    if (root.len == 0 or std.mem.indexOfScalar(u8, root, 0) != null) return 3;
    opened = open(root, client_id) catch |err| return status(err);
    return 0;
}

fn open(path: []const u8, id: ?*const Id) !*Engine {
    const e = try a.create(Engine);
    errdefer a.destroy(e);
    const r = try a.create(Remote);
    errdefer a.destroy(r);
    e.* = .{ .threaded = Io.Threaded.init(a, .{}), .root = undefined, .arena = undefined, .log = undefined, .forks = undefined, .trees = undefined, .remote = r };
    errdefer e.threaded.deinit();
    const io = e.threaded.io();
    e.root = try Io.Dir.cwd().openDir(io, path, .{ .follow_symlinks = false });
    errdefer e.root.close(io);
    var client_id: Id = undefined;
    if (id) |chosen| client_id = chosen.* else try io.randomSecure(&client_id);
    const store = try abi.storedIdentity(io, e.root);
    const xdg = if (std.c.getenv("XDG_RUNTIME_DIR")) |p| try a.dupe(u8, std.mem.span(p)) else null;
    errdefer if (xdg) |s| a.free(s);
    r.* = .{ .client = try legacy.Client.init(a, io, e.root, store, client_id), .xdg = xdg };
    errdefer r.client.deinit();
    try r.client.connect(e.root, xdg);
    return e;
}

pub fn close(e: *Engine) void {
    const r = e.remote.?;
    if (r.saved) |*s| s.deinit();
    if (r.client.stream != null and r.client.slot.unanswered() == null) {
        if (r.client.call(.bye, "")) |answer| {
            var owned = answer;
            owned.deinit();
        } else |_| {}
    }
    for (e.put_streams) |entry| if (entry) |p| a.destroy(p);
    r.waits.deinit(a);
    r.client.deinit();
    if (r.xdg) |s| a.free(s);
    a.destroy(r);
    e.root.close(e.threaded.io());
    e.threaded.deinit();
    a.destroy(e);
}

pub fn reconnect(e: *Engine) callconv(.c) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    const r = e.remote orelse return fail(e, error.NotOverSocket);
    if (r.saved != null) return fail(e, error.RequestPending);
    if (r.client.stream != null) return fail(e, error.AlreadyConnected);
    const previous = r.client.slot.life.?;
    r.cursor = null;
    const connected = r.client.connect(e.root, r.xdg);
    if (!std.meta.eql(previous, r.client.slot.life.?)) {
        var it = r.waits.valueIterator();
        while (it.next()) |floor| {
            floor.old = @max(floor.old, floor.current);
            floor.current = 0;
        }
    }
    connected catch |err| return fail(e, err);
    if (r.client.slot.unanswered()) |item| {
        const bytes = a.dupe(u8, item.payload) catch |err| {
            r.client.disconnect();
            return fail(e, err);
        };
        const answer = r.client.retry() catch |err| {
            a.free(bytes);
            return fail(e, err);
        };
        r.saved = .{ .op = item.metadata.operation, .bytes = bytes, .answer = answer };
    }
    return 0;
}

pub fn noNotify(e: *Engine, out: anytype) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    out.* = if (@TypeOf(out.*) == i32) -1 else 0;
    return fail(e, error.NotOverSocket);
}

pub fn invoke(e: *Engine, comptime op: Op, args: anytype) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    const r = e.remote.?;
    return attempt(e, r, op, args) catch |err| {
        fields.outputs(op, args, 8, "") catch unreachable;
        return fail(e, err);
    };
}
fn attempt(e: *Engine, r: *Remote, comptime op: Op, args: anytype) !i32 {
    const raw = try fields.encode(a, op, args, r.client.slot.life.?);
    var saved = false;
    defer if (!saved) a.free(raw);
    const key = try r.checkWait(op, raw);
    const token = if (op == .scan and args[4].* == 0) try freshCursor() else r.token;
    var answer = if (op == .scan) try r.scan(raw) else try r.call(op, raw);
    defer if (!saved) answer.deinit();
    if (answer.code() == 0 and op == .log_append_soft) {
        const node = key orelse return error.InvalidNode;
        const body = answer.result();
        const seq = std.mem.readInt(u64, body[body.len - 8 ..][0..8], .little);
        const entry = r.waits.getOrPutAssumeCapacity(node);
        if (!entry.found_existing) entry.value_ptr.* = .{};
        entry.value_ptr.current = @max(entry.value_ptr.current, seq);
    }
    fields.outputs(op, args, answer.code(), answer.result()) catch |err| {
        // The server may have committed the operation. Retain the completed
        // answer so another attempt to obtain a C buffer cannot execute it twice.
        if (err == error.OutOfMemory) {
            r.saved = .{ .op = op, .bytes = raw, .answer = answer };
            saved = true;
        }
        return err;
    };
    if (op == .scan and answer.code() == 0) {
        r.cursor = answer.cursor;
        r.token = token;
        args[4].* = token;
    }
    return resultCode(e, answer);
}

pub fn put(e: *Engine, ptr: ?[*]const u8, len: usize, out: *[34]u8) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    const r = e.remote.?;
    var hash: [34]u8 = @splat(0);
    defer out.* = hash;
    const value = slice(ptr, len, wire.max_blob_bytes) catch |err| return fail(e, err);
    var reply = if (r.saved) |s| blk: {
        if (s.op != .arena_put or s.bytes.len != value.len + 4 or !std.mem.eql(u8, s.bytes[4..], value)) return fail(e, error.RequestPending);
        r.saved = null;
        a.free(s.bytes);
        break :blk s.answer;
    } else r.client.put(value) catch |err| return fail(e, err);
    defer reply.deinit();
    if (reply.code() == 0) hash = reply.result()[0..34].*;
    return resultCode(e, reply);
}

pub fn snapshot(e: *Engine, ptr: ?[*]const u8, len: usize, base_ptr: ?[*]const u8, base_len: usize, flags: u32, out: *Buf) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    const r = e.remote.?;
    var manifest: Buf = .{};
    defer out.* = manifest;
    if (flags > 1 or (flags == 0 and (base_ptr != null or base_len != 0))) return fail(e, error.InvalidFlags);
    const path = slice(ptr, len, 4096) catch return fail(e, error.InvalidPath);
    const base = if (flags == 0) null else slice(base_ptr, base_len, 4096) catch return fail(e, error.InvalidPath);
    var buf: [8204]u8 = undefined;
    const view = r.client.snapshotPacket(path, base, &buf) catch |err| return fail(e, err);
    const packet = a.dupe(u8, view) catch |err| return fail(e, err);
    var saved = false;
    defer if (!saved) a.free(packet);
    var reply = r.call(.snapshot, packet) catch |err| return fail(e, err);
    defer if (!saved) reply.deinit();
    if (reply.code() == 0) {
        const data = a.dupe(u8, reply.result()[4..]) catch |err| {
            r.saved = .{ .op = .snapshot, .bytes = packet, .answer = reply };
            saved = true;
            return fail(e, err);
        };
        manifest = .{ .ptr = data.ptr, .len = data.len };
    }
    return resultCode(e, reply);
}

pub fn beginStream(e: *Engine, out: *?*Put) i32 {
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    out.* = null;
    const r = e.remote.?;
    const index = for (e.put_streams, 0..) |p, i| {
        if (p == null) break i;
    } else return fail(e, error.LimitExceeded);
    const p = a.create(Put) catch |err| return fail(e, err);
    defer if (out.* == null) a.destroy(p);
    var reply = r.call(.arena_put_begin, "") catch |err| return fail(e, err);
    defer reply.deinit();
    if (reply.code() != 0) return resultCode(e, reply);
    p.* = .{ .engine = e, .slot = index, .stream = undefined, .token = std.mem.readInt(u64, reply.result()[0..8], .little) };
    e.put_streams[index] = p;
    out.* = p;
    return 0;
}

pub fn chunk(p: *Put, ptr: ?[*]const u8, len: usize) i32 {
    const e = p.engine;
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    if (p.token == 0) return fail(e, error.BlobTooLarge);
    if (len > wire.max_blob_bytes) {
        const r = e.remote.?;
        if (r.saved != null) return fail(e, error.RequestPending);
        _ = r.client.ids.get(.stream, p.token) catch |err| return fail(e, err);
        discardStream(r, p.token);
        p.token = 0;
        return fail(e, error.BlobTooLarge);
    }
    const bytes = slice(ptr, len, wire.max_blob_bytes) catch |err| return fail(e, err);
    const data = a.alloc(u8, 12 + len) catch |err| return fail(e, err);
    defer a.free(data);
    std.mem.writeInt(u64, data[0..8], p.token, .little);
    std.mem.writeInt(u32, data[8..12], @intCast(len), .little);
    @memcpy(data[12..], bytes);
    var reply = e.remote.?.call(.arena_put_chunk, data) catch |err| return fail(e, err);
    defer reply.deinit();
    return resultCode(e, reply);
}

// Cleanup only. A replay result already belongs to this process and
// cannot be displaced by an internal abort. Never send a stale token.
fn discardStream(r: *Remote, token: u64) void {
    if (r.client.stream == null) return;
    _ = r.client.ids.get(.stream, token) catch return;
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, token, .little);
    var reply = r.client.call(.arena_put_abort, &bytes) catch return r.client.disconnect();
    defer reply.deinit();
    if (reply.code() != 0) r.client.disconnect();
}

fn end(p: *Put, op: Op, out: ?*[34]u8) i32 {
    const e = p.engine;
    e.mutex.lockUncancelable(e.threaded.io());
    defer e.mutex.unlock(e.threaded.io());
    defer {
        e.put_streams[p.slot] = null;
        a.destroy(p);
    }
    if (out) |hash| hash.* = @splat(0);
    if (p.token == 0) return fail(e, error.BlobTooLarge);
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, p.token, .little);
    var reply = e.remote.?.call(op, &bytes) catch |err| {
        if (err == error.RequestPending) discardStream(e.remote.?, p.token) else if (err != error.UnknownStream) e.remote.?.client.disconnect();
        return fail(e, err);
    };
    defer reply.deinit();
    if (reply.code() == 0) {
        if (out) |hash| hash.* = reply.result()[0..34].*;
    }
    return resultCode(e, reply);
}
pub fn finish(p: *Put, out: *[34]u8) i32 {
    return end(p, .arena_put_finish, out);
}
pub fn abort(p: *Put) void {
    _ = end(p, .arena_put_abort, null);
}
