//! The initial legacy RUR1 operations on one real Format-2 writer. Callers
//! serialize dispatch, including error capture, and must stop on OutcomeUnknown.
//! Session, framing, replay, and connection-owned resources belong to the host.
const std = @import("std");
const abi = @import("../grove_abi.zig").legacy_server;
const frame = @import("../storage/store_frame.zig");
const wire = @import("../storage/store_payload.zig");
const handles = @import("legacy_handles.zig");
const Allocator = std.mem.Allocator;

pub const Engine = abi.Handle;
pub const open = abi.openV1;
pub const close = abi.close;
pub const identity = abi.identity;
/// Borrowed directory descriptor. The engine is its sole owner.
pub const dir = abi.dir;

pub const Reply = struct {
    code: u32,
    payload: []u8,

    pub fn deinit(self: Reply, a: Allocator) void {
        a.free(self.payload);
    }
};

/// One writable engine serializes access to every connection's resources.
/// Drop this table under the same engine turn before discarding the connection.
pub const Resources = struct {
    ids: handles.Handles = .{},
    streams: [handles.max_streams]?*abi.Stream = @splat(null),

    pub fn deinit(self: *Resources, engine: *Engine) void {
        for (self.streams) |stream| abi.putAbort(stream);
        self.streams = @splat(null);
        for (self.ids.forks) |entry| {
            if (entry.remote != 0) _ = abi.mapDrop(engine, entry.remote);
        }
        self.ids.reset();
    }
};

pub fn supports(op: frame.Operation) bool {
    return plain(op) or resourceKind(op) != null;
}

fn resourceKind(op: frame.Operation) ?handles.Kind {
    return switch (op) {
        .arena_put_begin, .arena_put_chunk, .arena_put_finish, .arena_put_abort => .stream,
        .map_fork, .map_get, .map_set, .map_seal, .map_drop, .map_list, .map_list_entries => .fork,
        else => null,
    };
}

fn plain(op: frame.Operation) bool {
    return switch (op) {
        .log_head, .get_key, .arena_has, .arena_put, .arena_get, .barrier, .map_empty, .map_len, .map_get_sealed => true,
        else => false,
    };
}

/// The returned payload starts with RU-05 length-prefixed error text, followed
/// by the operation's wire results on success. A code-12 engine outcome leaves
/// no reply. No application write from class K can enter this dispatch path.
pub fn dispatch(a: Allocator, engine: *Engine, operation: frame.Operation, payload: []const u8) !Reply {
    if (!plain(operation)) return reply(a, 8, "UnknownOperation", &.{}, &.{});
    if (try validateRequest(a, operation, payload)) |invalid| return invalid;
    var r = wire.Reader.init(payload);
    switch (operation) {
        .log_head => {
            const node = try r.bytes();
            var head: u64 = undefined;
            const rc = abi.logHead(engine, node.ptr, node.len, &head);
            if (rc != 0) return refusal(a, engine, rc);
            var raw: [8]u8 = undefined;
            std.mem.writeInt(u64, &raw, head, .little);
            return reply(a, 0, "", &raw, &.{});
        },
        .get_key => {
            const key = try r.bytes();
            var found: i32 = undefined;
            var raw: [35]u8 = @splat(0);
            const rc = abi.getKey(engine, key.ptr, key.len, &found, raw[1..35]);
            if (rc != 0) return refusal(a, engine, rc);
            raw[0] = @intFromBool(found != 0);
            return reply(a, 0, "", &raw, &.{});
        },
        .arena_has => {
            const hash = try r.hash();
            var present: i32 = undefined;
            const rc = abi.arenaHas(engine, hash, &present);
            if (rc != 0) return refusal(a, engine, rc);
            return reply(a, 0, "", &.{@intFromBool(present != 0)}, &.{});
        },
        .arena_put => {
            const bytes = try r.limitedBytes(wire.max_blob_bytes);
            var hash: [34]u8 = undefined;
            const rc = abi.arenaPut(engine, bytes.ptr, bytes.len, &hash);
            if (rc != 0) return refusal(a, engine, rc);
            return reply(a, 0, "", &hash, &.{});
        },
        .arena_get => {
            const hash = try r.hash();
            const whole = try r.boolean();
            const start = try r.int(u64);
            const end = try r.int(u64);
            var raw: abi.Buffer = .{};
            const rc = abi.arenaGet(engine, hash, @intFromBool(whole), start, end, &raw);
            defer abi.freeBuffer(raw);
            if (rc != 0) return refusal(a, engine, rc);
            // The existing ABI reports an invalid range as a successful empty buffer.
            if (raw.len > wire.max_blob_bytes) return reply(a, 7, "AnswerTooLarge", &.{}, &.{});
            var length: [4]u8 = undefined;
            std.mem.writeInt(u32, &length, @intCast(raw.len), .little);
            const data = if (raw.ptr) |ptr| ptr[0..raw.len] else &.{};
            return reply(a, 0, "", &length, data);
        },
        .map_empty => {
            var hash: [34]u8 = undefined;
            const rc = abi.mapEmpty(engine, &hash);
            if (rc != 0) return refusal(a, engine, rc);
            return reply(a, 0, "", &hash, &.{});
        },
        .map_len => {
            const hash = try r.hash();
            var len: u64 = undefined;
            const rc = abi.mapLen(engine, hash, &len);
            if (rc != 0) return refusal(a, engine, rc);
            var raw: [8]u8 = undefined;
            std.mem.writeInt(u64, &raw, len, .little);
            return reply(a, 0, "", &raw, &.{});
        },
        .map_get_sealed => {
            const hash = try r.hash();
            const path = try r.bytes();
            var found: i32 = undefined;
            var raw: [49]u8 = @splat(0);
            const rc = abi.mapGetSealed(engine, hash, path.ptr, path.len, &found, raw[1..49]);
            if (rc != 0) return refusal(a, engine, rc);
            raw[0] = @intFromBool(found != 0);
            return reply(a, 0, "", &raw, &.{});
        },
        .barrier => {
            const rc = abi.barrier(engine);
            if (rc != 0) return refusal(a, engine, rc);
            return reply(a, 0, "", &.{}, &.{});
        },
        else => unreachable,
    }
}

/// Execute a legacy operation with the caller's connection-local resources.
/// The application must keep its engine turn until this function returns.
pub fn dispatchOwned(a: Allocator, engine: *Engine, resources: *Resources, op: frame.Operation, payload: []const u8) !Reply {
    const kind = resourceKind(op) orelse return dispatch(a, engine, op, payload);
    if (try validateRequest(a, op, payload)) |invalid| return invalid;
    var r = wire.Reader.init(payload);
    if (op == .arena_put_begin or op == .map_fork) return acquire(a, engine, resources, kind, &r);
    const token = try r.int(u64);
    const remote = resources.ids.get(kind, token) catch return switch (kind) {
        .fork => reply(a, 4, "UnknownFork", &.{}, &.{}),
        .stream => reply(a, 3, "UnknownStream", &.{}, &.{}),
    };
    return switch (kind) {
        .stream => dispatchStream(a, engine, resources, op, token, @intCast(remote - 1), &r),
        .fork => dispatchFork(a, engine, resources, op, token, remote, &r),
    };
}

fn acquire(a: Allocator, engine: *Engine, resources: *Resources, kind: handles.Kind, r: *wire.Reader) !Reply {
    resources.ids.checkCapacity(kind) catch return reply(a, 7, "LimitExceeded", &.{}, &.{});
    const out = try fixed(a, 8);
    errdefer out.deinit(a);
    const remote: u64 = switch (kind) {
        .fork => fork: {
            const hash = try r.hash();
            var id: u64 = undefined;
            const rc = abi.mapFork(engine, hash, &id);
            if (rc != 0) {
                const refused = try refusal(a, engine, rc);
                out.deinit(a);
                return refused;
            }
            break :fork id;
        },
        .stream => stream: {
            const slot = std.mem.indexOfScalar(?*abi.Stream, &resources.streams, null).?;
            const rc = abi.putBegin(engine, &resources.streams[slot]);
            if (rc != 0) {
                const refused = try refusal(a, engine, rc);
                out.deinit(a);
                return refused;
            }
            break :stream slot + 1;
        },
    };
    // Capacity was checked before the engine call. Engine fork IDs do not
    // repeat, and a stream slot can be reused only after removing its binding.
    const token = resources.ids.insert(kind, remote) catch unreachable;
    std.mem.writeInt(u64, out.payload[4..12], token, .little);
    return out;
}

fn dispatchStream(a: Allocator, engine: *Engine, resources: *Resources, op: frame.Operation, token: u64, slot: usize, r: *wire.Reader) !Reply {
    const stream = resources.streams[slot].?;
    if (op == .arena_put_chunk) {
        const bytes = try r.bytes();
        const out = try fixed(a, 0);
        return complete(a, engine, out, abi.putChunk(stream, bytes.ptr, bytes.len));
    }
    _ = resources.ids.remove(.stream, token) catch unreachable;
    resources.streams[slot] = null;
    if (op == .arena_put_abort) {
        abi.putAbort(stream);
        return fixed(a, 0);
    }
    // Once a valid finish consumes the token, there is no subsequent abort.
    // If reserving the answer fails, discard the uncommitted native stream.
    const out = fixed(a, 34) catch |err| {
        abi.putAbort(stream);
        return err;
    };
    return complete(a, engine, out, abi.putFinish(stream, out.payload[4..38]));
}

fn dispatchFork(a: Allocator, engine: *Engine, resources: *Resources, op: frame.Operation, token: u64, fork: u64, r: *wire.Reader) !Reply {
    switch (op) {
        .map_drop, .map_seal => {
            const out = try fixed(a, if (op == .map_seal) 34 else 0);
            const rc = if (op == .map_seal) abi.mapSeal(engine, fork, out.payload[4..38]) else abi.mapDrop(engine, fork);
            if (rc == 0) _ = resources.ids.remove(.fork, token) catch unreachable;
            return complete(a, engine, out, rc);
        },
        .map_set => {
            const path = try r.bytes();
            const leaf = try r.leaf(true);
            const out = try fixed(a, 0);
            return complete(a, engine, out, abi.mapSet(engine, fork, path.ptr, path.len, leaf));
        },
        .map_get => {
            const path = try r.bytes();
            const out = try fixed(a, 49);
            var found: i32 = undefined;
            const rc = abi.mapGet(engine, fork, path.ptr, path.len, &found, out.payload[5..53]);
            out.payload[4] = @intFromBool(found != 0);
            return complete(a, engine, out, rc);
        },
        .map_list, .map_list_entries => {
            const path = try r.bytes();
            var raw: abi.Buffer = .{};
            const rc = if (op == .map_list)
                abi.mapList(engine, fork, path.ptr, path.len, &raw)
            else
                abi.mapListEntries(engine, fork, path.ptr, path.len, &raw);
            defer abi.freeBuffer(raw);
            if (rc != 0) return refusal(a, engine, rc);
            if (raw.len > frame.max_message_payload - 8) return reply(a, 7, "AnswerTooLarge", &.{}, &.{});
            var length: [4]u8 = undefined;
            std.mem.writeInt(u32, &length, @intCast(raw.len), .little);
            const data = if (raw.ptr) |ptr| ptr[0..raw.len] else &.{};
            return reply(a, 0, "", &length, data);
        },
        else => unreachable,
    }
}

fn validateRequest(a: Allocator, op: frame.Operation, payload: []const u8) !?Reply {
    wire.validate(.{ .kind = .request, .operation = op, .number = 1 }, payload) catch |err| switch (err) {
        error.RequestTooLarge => return try reply(a, 7, "RequestTooLarge", &.{}, &.{}),
        else => return try reply(a, 3, "Malformed", &.{}, &.{}),
    };
    return null;
}

fn fixed(a: Allocator, fields: usize) !Reply {
    const out = try a.alloc(u8, 4 + fields);
    @memset(out[0..4], 0);
    return .{ .code = 0, .payload = out };
}

fn complete(a: Allocator, engine: *Engine, out: Reply, code: i32) !Reply {
    if (code == 0) return out;
    out.deinit(a);
    return refusal(a, engine, code);
}

fn refusal(a: Allocator, engine: *Engine, rc: i32) !Reply {
    if (rc == 12) return error.OutcomeUnknown;
    var text: [wire.max_error_text]u8 = undefined;
    const len = abi.lastError(engine, &text, text.len);
    return reply(a, @intCast(rc), text[0..@min(len, text.len)], &.{}, &.{});
}

fn reply(a: Allocator, code: u32, text: []const u8, fields: []const u8, data: []const u8) !Reply {
    const out = try a.alloc(u8, 4 + text.len + fields.len + data.len);
    std.mem.writeInt(u32, out[0..4], @intCast(text.len), .little);
    @memcpy(out[4..][0..text.len], text);
    @memcpy(out[4 + text.len ..][0..fields.len], fields);
    @memcpy(out[4 + text.len + fields.len ..], data);
    return .{ .code = code, .payload = out };
}

const testing = std.testing;

fn run(engine: *Engine, op: frame.Operation, request: []const u8, expected_code: u32, expected: []const u8) !void {
    const result = try dispatch(testing.allocator, engine, op, request);
    defer result.deinit(testing.allocator);
    try testing.expectEqual(expected_code, result.code);
    try testing.expectEqualSlices(u8, expected, result.payload);
    try wire.validate(.{ .kind = .answer, .operation = op, .number = 1, .code = result.code }, result.payload);
}

test "transaction legacy engine dispatch uses the actual writer and canonical fixed replies" {
    const native = @import("../grove_abi.zig").test_api;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const store = path[0..try tmp.dir.realPath(testing.io, &path)];
    const engine = try open(store, "local");
    defer close(engine);
    try testing.expectError(error.StoreOwned, open(store, "local"));
    var competing_abi: ?*Engine = null;
    try testing.expectEqual(8, native.openV1(store.ptr, store.len, "local", 5, &competing_abi));
    try testing.expectEqual(@as(?*Engine, null), competing_abi);
    try testing.expectError(error.OutcomeUnknown, refusal(testing.allocator, engine, 12));
    var engine_path: [4096]u8 = undefined;
    const opened = dir(engine);
    try testing.expectEqualStrings(store, engine_path[0..try opened.realPath(testing.io, &engine_path)]);
    try run(engine, .log_head, "\x05\x00\x00\x00local", 0, &(@as([12]u8, @splat(0))));
    var appended: native.Buffer = .{};
    defer native.free(appended);
    try testing.expectEqual(0, native.append(engine, "local", 5, "t", 1, "2026-12-25T00:00:00Z", 20, "{}", 2, &appended));
    try run(engine, .log_head, "\x05\x00\x00\x00local", 0, "\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00");
    try run(engine, .log_head, "\x01\x00\x00\x00/", 3, "\x0b\x00\x00\x00InvalidNode");
    try run(engine, .log_head, "\x05\x00\x00\x00localx", 3, "\x09\x00\x00\x00Malformed");
    try run(engine, .get_key, "\x01\x00\x00\x00x", 0, &(@as([39]u8, @splat(0))));
    var hash: [34]u8 = undefined;
    try testing.expectEqual(0, native.arenaPut(engine, "v", 1, &hash));
    var found: i32 = undefined;
    var current: [34]u8 = undefined;
    try testing.expectEqual(0, native.cas(engine, "x", 1, null, &hash, &found, &current));
    try run(engine, .get_key, "\x01\x00\x00\x00x", 0, &("\x00\x00\x00\x00\x01".* ++ hash));
    try run(engine, .barrier, &.{}, 0, "\x00\x00\x00\x00");
    try run(engine, .log_append, &.{}, 8, "\x10\x00\x00\x00UnknownOperation");
    try run(engine, .log_head, "\x05\x00\x00\x00local", 0, "\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00");
}

test "transaction legacy engine dispatch retains arena status and range semantics across reopen" {
    const arena = @import("../storage/arena.zig");
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const store = path[0..try tmp.dir.realPath(testing.io, &path)];
    const hash = arena.blake3Multihash("abc");
    const whole = hash ++ [1]u8{1} ++ [1]u8{0} ** 16;
    var store_id: [16]u8 = undefined;
    {
        const engine = try open(store, "local");
        defer close(engine);
        store_id = identity(engine);
        try run(engine, .arena_has, &hash, 0, "\x00\x00\x00\x00\x00");
        try run(engine, .arena_get, &whole, 1, "\x08\x00\x00\x00NotFound");
        try run(engine, .arena_put, "\x03\x00\x00\x00abc", 0, &("\x00\x00\x00\x00".* ++ hash));
        try run(engine, .arena_put, "\x03\x00\x00\x00abc", 0, &("\x00\x00\x00\x00".* ++ hash));
    }
    const engine = try open(store, "local");
    defer close(engine);
    try testing.expectEqual(store_id, identity(engine));
    try run(engine, .arena_has, &hash, 0, "\x00\x00\x00\x00\x01");
    try run(engine, .arena_get, &whole, 0, "\x00\x00\x00\x00\x03\x00\x00\x00abc");
    var range = hash ++ [1]u8{0} ** 17;
    std.mem.writeInt(u64, range[35..43], 1, .little);
    std.mem.writeInt(u64, range[43..51], 3, .little);
    try run(engine, .arena_get, &range, 0, "\x00\x00\x00\x00\x02\x00\x00\x00bc");
    std.mem.writeInt(u64, range[35..43], 4, .little);
    try run(engine, .arena_get, &range, 0, "\x00\x00\x00\x00\x00\x00\x00\x00");
}

fn owned(engine: *Engine, resources: *Resources, op: frame.Operation, request: []const u8, code: u32) !Reply {
    const result = try dispatchOwned(testing.allocator, engine, resources, op, request);
    errdefer result.deinit(testing.allocator);
    try testing.expectEqual(code, result.code);
    try wire.validate(.{ .kind = .answer, .operation = op, .number = 1, .code = result.code }, result.payload);
    return result;
}

fn expectOwned(engine: *Engine, resources: *Resources, op: frame.Operation, request: []const u8, code: u32, expected: []const u8) !void {
    const result = try owned(engine, resources, op, request, code);
    defer result.deinit(testing.allocator);
    try testing.expectEqualSlices(u8, expected, result.payload);
}

fn openResource(engine: *Engine, resources: *Resources, op: frame.Operation, request: []const u8) ![8]u8 {
    const result = try owned(engine, resources, op, request, 0);
    defer result.deinit(testing.allocator);
    try testing.expectEqualSlices(u8, "\x00\x00\x00\x00", result.payload[0..4]);
    const token = result.payload[4..12].*;
    try testing.expect(std.mem.readInt(u64, &token, .little) != 0);
    return token;
}

test "transaction legacy streams are private, bounded and released on finish or disconnect" {
    const arena = @import("../storage/arena.zig");
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const engine = try open(path[0..try tmp.dir.realPath(testing.io, &path)], "local");
    defer close(engine);
    var owner: Resources = .{};
    defer owner.deinit(engine);
    var other: Resources = .{};
    defer other.deinit(engine);

    const stream = try openResource(engine, &owner, .arena_put_begin, &.{});
    try expectOwned(engine, &other, .arena_put_chunk, &(stream ++ "\x01\x00\x00\x00!".*), 3, "\x0d\x00\x00\x00UnknownStream");
    try expectOwned(engine, &other, .arena_put_finish, &stream, 3, "\x0d\x00\x00\x00UnknownStream");
    try expectOwned(engine, &owner, .arena_put_chunk, &(stream ++ "\x02\x00\x00\x00ab".*), 0, "\x00\x00\x00\x00");
    // Reserving an answer fails before the chunk touches the native stream.
    var failing_chunk = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, dispatchOwned(failing_chunk.allocator(), engine, &owner, .arena_put_chunk, &(stream ++ "\x01\x00\x00\x00!".*)));
    try expectOwned(engine, &owner, .arena_put_chunk, &(stream ++ "\x01\x00\x00\x00c".*), 0, "\x00\x00\x00\x00");
    try expectOwned(engine, &owner, .arena_put_finish, &stream, 0, &("\x00\x00\x00\x00".* ++ arena.blake3Multihash("abc")));
    try expectOwned(engine, &owner, .arena_put_abort, &stream, 3, "\x0d\x00\x00\x00UnknownStream");

    const lost = try openResource(engine, &owner, .arena_put_begin, &.{});
    try expectOwned(engine, &owner, .arena_put_chunk, &(lost ++ "\x04\x00\x00\x00lost".*), 0, "\x00\x00\x00\x00");
    var failing_finish = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, dispatchOwned(failing_finish.allocator(), engine, &owner, .arena_put_finish, &lost));
    try expectOwned(engine, &owner, .arena_put_finish, &lost, 3, "\x0d\x00\x00\x00UnknownStream");
    try run(engine, .arena_has, &arena.blake3Multihash("lost"), 0, "\x00\x00\x00\x00\x00");

    for (0..handles.max_streams) |_| _ = try openResource(engine, &owner, .arena_put_begin, &.{});
    try expectOwned(engine, &owner, .arena_put_begin, &.{}, 7, "\x0d\x00\x00\x00LimitExceeded");
    try expectOwned(engine, &other, .arena_put_begin, &.{}, 7, "\x0d\x00\x00\x00LimitExceeded");
    owner.deinit(engine);
    const fresh = try openResource(engine, &other, .arena_put_begin, &.{});
    try expectOwned(engine, &other, .arena_put_abort, &fresh, 0, "\x00\x00\x00\x00");
    try expectOwned(engine, &other, .arena_put_abort, &fresh, 3, "\x0d\x00\x00\x00UnknownStream");
}

test "transaction legacy forks isolate readers and release on seal, drop and disconnect" {
    const arena = @import("../storage/arena.zig");
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const engine = try open(path[0..try tmp.dir.realPath(testing.io, &path)], "local");
    defer close(engine);
    var owner: Resources = .{};
    defer owner.deinit(engine);
    var other: Resources = .{};
    defer other.deinit(engine);

    const empty = try owned(engine, &owner, .map_empty, &.{}, 0);
    defer empty.deinit(testing.allocator);
    const base = empty.payload[4..38].*;
    const fork = try openResource(engine, &owner, .map_fork, &base);
    const path_field = "\x01\x00\x00\x00a".*;
    const content = arena.blake3Multihash("x");
    try run(engine, .arena_put, "\x01\x00\x00\x00x", 0, &("\x00\x00\x00\x00".* ++ content));
    var leaf: [48]u8 = @splat(0);
    leaf[1..35].* = content;
    std.mem.writeInt(u32, leaf[35..39], 0o100644, .little);
    std.mem.writeInt(u64, leaf[40..48], 1, .little);
    try expectOwned(engine, &other, .map_set, &(fork ++ path_field ++ leaf), 4, "\x0b\x00\x00\x00UnknownFork");
    try expectOwned(engine, &other, .map_drop, &fork, 4, "\x0b\x00\x00\x00UnknownFork");
    try expectOwned(engine, &owner, .map_get, &(fork ++ path_field), 0, &([1]u8{0} ** 53));
    try expectOwned(engine, &owner, .map_set, &(fork ++ path_field ++ leaf), 0, "\x00\x00\x00\x00");
    try expectOwned(engine, &owner, .map_get, &(fork ++ path_field), 0, &("\x00\x00\x00\x00\x01".* ++ leaf));
    try expectOwned(engine, &owner, .map_list, &(fork ++ [1]u8{0} ** 4), 0, &("\x00\x00\x00\x00\x35\x00\x00\x00".* ++ path_field ++ leaf));
    try expectOwned(engine, &owner, .map_list_entries, &(fork ++ [1]u8{0} ** 4), 0, &("\x00\x00\x00\x00\x36\x00\x00\x00\x00".* ++ path_field ++ leaf));
    var failing_seal = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, dispatchOwned(failing_seal.allocator(), engine, &owner, .map_seal, &fork));
    const sealed = try owned(engine, &owner, .map_seal, &fork, 0);
    defer sealed.deinit(testing.allocator);
    const tree = sealed.payload[4..38].*;
    try expectOwned(engine, &owner, .map_get, &(fork ++ path_field), 4, "\x0b\x00\x00\x00UnknownFork");
    try expectOwned(engine, &other, .map_get_sealed, &(tree ++ path_field), 0, &("\x00\x00\x00\x00\x01".* ++ leaf));
    try expectOwned(engine, &other, .map_len, &tree, 0, "\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00");

    const dropped = try openResource(engine, &owner, .map_fork, &base);
    try expectOwned(engine, &owner, .map_drop, &dropped, 0, "\x00\x00\x00\x00");
    const retained = try openResource(engine, &owner, .map_fork, &base);
    const native_id = try owner.ids.get(.fork, std.mem.readInt(u64, &retained, .little));
    const separate = try openResource(engine, &other, .map_fork, &base);
    owner.deinit(engine);
    try testing.expectEqual(4, abi.mapDrop(engine, native_id));
    try expectOwned(engine, &owner, .map_drop, &retained, 4, "\x0b\x00\x00\x00UnknownFork");
    try expectOwned(engine, &other, .map_drop, &separate, 0, "\x00\x00\x00\x00");
}
