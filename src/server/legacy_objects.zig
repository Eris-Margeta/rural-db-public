//! Legacy RUR1 object operations on a serialized native writer.
const std = @import("std");
const abi = @import("../grove_abi.zig").legacy_server;
const frame = @import("../storage/store_frame.zig");
const wire = @import("../storage/store_payload.zig");
const Reply = @import("legacy_engine.zig").Reply;
const Allocator = std.mem.Allocator;
const Engine = abi.Handle;
const blob_prefix = 2 * @sizeOf(u32);

pub fn supports(op: frame.Operation) bool {
    return switch (op) {
        .arena_put_sealed, .arena_sealed_meta, .arena_redact, .arena_import_redaction, .arena_collected, .map_diff, .sync_mode => true,
        else => false,
    };
}

/// The host serializes dispatch and fences the writer on OutcomeUnknown.
pub fn dispatch(a: Allocator, engine: *Engine, op: frame.Operation, payload: []const u8) !Reply {
    if (!supports(op)) return makeReply(a, 8, "UnknownOperation", &.{}, &.{});
    wire.validate(.{ .kind = .request, .operation = op, .number = 1 }, payload) catch |err| switch (err) {
        error.RequestTooLarge => return makeReply(a, 7, "RequestTooLarge", &.{}, &.{}),
        else => return makeReply(a, 3, "Malformed", &.{}, &.{}),
    };
    var r = wire.Reader.init(payload);
    switch (op) {
        .arena_put_sealed => {
            const ciphertext = try r.limitedBytes(wire.max_blob_bytes);
            const key = try r.limitedBytes(wire.max_key_id);
            const size = try r.int(u64);
            var hash: [34]u8 = undefined;
            const rc = abi.arenaPutSealed(engine, ciphertext.ptr, ciphertext.len, key.ptr, key.len, size, &hash);
            if (rc != 0) return refusal(a, engine, rc);
            return makeReply(a, 0, "", &hash, &.{});
        },
        .arena_sealed_meta => {
            const hash = try r.hash();
            var found: i32 = undefined;
            var size: u64 = undefined;
            var key: abi.Buffer = .{};
            const rc = abi.arenaSealedMeta(engine, hash, &found, &size, &key);
            defer abi.freeBuffer(key);
            if (rc != 0) return refusal(a, engine, rc);
            if (found == 0) return makeReply(a, 0, "", &(@as([13]u8, @splat(0))), &.{});
            if (found != 1 or key.len == 0 or key.len > wire.max_key_id) return error.InvalidEngineReply;
            const key_bytes = (key.ptr orelse return error.InvalidEngineReply)[0..key.len];
            var fields: [13]u8 = undefined;
            fields[0] = 1;
            std.mem.writeInt(u64, fields[1..9], size, .little);
            std.mem.writeInt(u32, fields[9..13], @intCast(key.len), .little);
            return makeReply(a, 0, "", &fields, key_bytes);
        },
        .arena_redact, .arena_import_redaction => {
            const address = try r.hash();
            const ciphertext = try r.hash();
            const rc = if (op == .arena_redact)
                abi.arenaRedact(engine, address, ciphertext)
            else
                abi.arenaImportRedaction(engine, address, ciphertext);
            if (rc != 0) return refusal(a, engine, rc);
            return makeReply(a, 0, "", &.{}, &.{});
        },
        .arena_collected => {
            const address = try r.hash();
            var collected: i32 = undefined;
            const rc = abi.arenaCollected(engine, address, &collected);
            if (rc != 0) return refusal(a, engine, rc);
            if (collected != 0 and collected != 1) return error.InvalidEngineReply;
            return makeReply(a, 0, "", &.{@intCast(collected)}, &.{});
        },
        .map_diff => {
            const before = try r.hash();
            const after = try r.hash();
            var diff: abi.Buffer = .{};
            const rc = abi.mapDiff(engine, before, after, &diff);
            defer abi.freeBuffer(diff);
            if (rc != 0) return refusal(a, engine, rc);
            return blobReply(a, diff, frame.max_message_payload);
        },
        .sync_mode => {
            const rc = abi.syncMode(engine, try r.int(u32));
            if (rc != 0) return refusal(a, engine, rc);
            return makeReply(a, 0, "", &.{}, &.{});
        },
        else => unreachable,
    }
}

/// Like the native API, the engine produces the full diff. Reject an answer
/// that won't fit before allocating a wire copy or sending any reply bytes.
fn blobReply(a: Allocator, native: abi.Buffer, ceiling: usize) !Reply {
    if (ceiling < blob_prefix or native.len > ceiling - blob_prefix)
        return makeReply(a, 7, "AnswerTooLarge", &.{}, &.{});
    const data: []const u8 = if (native.len == 0) &.{} else (native.ptr orelse return error.InvalidEngineReply)[0..native.len];
    var length: [4]u8 = undefined;
    std.mem.writeInt(u32, &length, @intCast(data.len), .little);
    return makeReply(a, 0, "", &length, data);
}

fn refusal(a: Allocator, engine: *Engine, code: i32) !Reply {
    if (code == 12) return error.OutcomeUnknown;
    if (code < 1 or code > 12) return error.InvalidEngineStatus;
    var text: [wire.max_error_text]u8 = undefined;
    const len = @min(abi.lastError(engine, &text, text.len), text.len);
    return makeReply(a, @intCast(code), text[0..len], &.{}, &.{});
}

fn makeReply(a: Allocator, code: u32, text: []const u8, fields: []const u8, data: []const u8) !Reply {
    const out = try a.alloc(u8, 4 + text.len + fields.len + data.len);
    std.mem.writeInt(u32, out[0..4], @intCast(text.len), .little);
    @memcpy(out[4..][0..text.len], text);
    @memcpy(out[4 + text.len ..][0..fields.len], fields);
    @memcpy(out[4 + text.len + fields.len ..], data);
    return .{ .code = code, .payload = out };
}

const testing = std.testing;
const test_a = testing.allocator;
const io = testing.io;
const arena = @import("../storage/arena.zig");
const native_test = @import("../grove_abi.zig").test_api;
const ok = "\x00" ** 4;

fn openTest(dir: std.Io.Dir) !*Engine {
    var path: [4096]u8 = undefined;
    return abi.openV1(path[0..try dir.realPath(io, &path)], "local");
}

fn expectReply(engine: *Engine, op: frame.Operation, bytes: []const u8, code: u32, expected: []const u8) !void {
    const response = try dispatch(test_a, engine, op, bytes);
    defer response.deinit(test_a);
    try testing.expectEqual(code, response.code);
    try testing.expectEqualSlices(u8, expected, response.payload);
    try wire.validate(.{ .kind = .answer, .operation = op, .number = 1, .code = code }, response.payload);
}

test "transaction legacy objects seal, inspect, redact and import with native outcomes" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const engine = try openTest(tmp.dir);
    defer abi.close(engine);
    const sealed = arena.blake3Multihash("sealed");
    const ordinary = arena.blake3Multihash("plaintext");
    const missing = arena.blake3Multihash("remote plaintext");
    try expectReply(engine, .arena_sealed_meta, &sealed, 0, "\x00" ** 17);
    try expectReply(engine, .arena_put_sealed, "\x06\x00\x00\x00sealed\x00\x00\x00\x00\x34\x12\x00\x00\x00\x00\x00\x00", 3, "\x11\x00\x00\x00InvalidSealedMeta");
    const seal_request = "\x06\x00\x00\x00sealed\x03\x00\x00\x00k\x00y\x34\x12\x00\x00\x00\x00\x00\x00";
    try expectReply(engine, .arena_put_sealed, seal_request, 0, &(ok.* ++ sealed));
    try expectReply(engine, .arena_put_sealed, seal_request, 0, &(ok.* ++ sealed));
    try expectReply(engine, .arena_sealed_meta, &sealed, 0, "\x00\x00\x00\x00\x01\x34\x12\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00k\x00y");

    var stored: [34]u8 = undefined;
    try testing.expectEqual(0, abi.arenaPut(engine, "plaintext", "plaintext".len, &stored));
    try testing.expectEqual(ordinary, stored);
    try expectReply(engine, .arena_redact, &(ordinary ++ missing), 1, "\x08\x00\x00\x00NotFound");
    try expectReply(engine, .arena_import_redaction, &(ordinary ++ sealed), 2, "\x09\x00\x00\x00Immutable");
    for (0..2) |_| {
        try expectReply(engine, .arena_redact, &(ordinary ++ sealed), 0, ok);
        try expectReply(engine, .arena_import_redaction, &(missing ++ sealed), 0, ok);
    }
    for ([_][34]u8{ ordinary, missing }) |address| {
        var native: abi.Buffer = .{};
        defer abi.freeBuffer(native);
        try testing.expectEqual(9, abi.arenaGet(engine, &address, 1, 0, 0, &native));
        try expectReply(engine, .arena_collected, &address, 0, "\x00" ** 5);
    }
}

test "transaction legacy objects wrap a real map diff and refuse an over-limit copy" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const engine = try openTest(tmp.dir);
    defer abi.close(engine);
    var before: [34]u8 = undefined;
    var after: [34]u8 = undefined;
    var fork: u64 = 0;
    try testing.expectEqual(0, abi.mapEmpty(engine, &before));
    try testing.expectEqual(0, abi.mapFork(engine, &before, &fork));
    var blob: [34]u8 = undefined;
    try testing.expectEqual(0, abi.arenaPut(engine, "content", "content".len, &blob));
    var leaf: [48]u8 = @splat(0);
    leaf[1..35].* = blob;
    std.mem.writeInt(u32, leaf[35..39], 0o100644, .little);
    std.mem.writeInt(u64, leaf[40..48], "content".len, .little);
    try testing.expectEqual(0, abi.mapSet(engine, fork, "file", "file".len, &leaf));
    try testing.expectEqual(0, abi.mapSeal(engine, fork, &after));
    var native: abi.Buffer = .{};
    defer abi.freeBuffer(native);
    try testing.expectEqual(0, abi.mapDiff(engine, &before, &after, &native));
    try testing.expect(native.len != 0);
    const wrapped = try dispatch(test_a, engine, .map_diff, &(before ++ after));
    defer wrapped.deinit(test_a);
    try testing.expectEqual(0, wrapped.code);
    try wire.validate(.{ .kind = .answer, .operation = .map_diff, .number = 1 }, wrapped.payload);
    var r = wire.Reader.init(wrapped.payload);
    try testing.expectEqual(0, (try r.bytes()).len);
    try testing.expectEqualSlices(u8, native.ptr.?[0..native.len], try r.bytes());
    try r.finish();
    const rejected = try blobReply(test_a, native, wrapped.payload.len - 1);
    defer rejected.deinit(test_a);
    try testing.expectEqual(7, rejected.code);
    try testing.expectEqualStrings("\x0e\x00\x00\x00AnswerTooLarge", rejected.payload);
    try expectReply(engine, .map_diff, &(after ++ after), 0, "\x00" ** 8);
}

test "transaction legacy objects report collection and reject unsafe sync mode" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const engine = try openTest(tmp.dir);
    defer abi.close(engine);
    var address: [34]u8 = undefined;
    const content = "unreferenced data";
    try testing.expectEqual(0, abi.arenaPut(engine, content, content.len, &address));
    try expectReply(engine, .arena_collected, &address, 0, "\x00" ** 5);
    var plan: abi.Buffer = .{};
    defer abi.freeBuffer(plan);
    var plan_address: [34]u8 = undefined;
    try testing.expectEqual(0, native_test.reclaimPlan(engine, 1, &address, 1, &plan, &plan_address));
    var report: abi.Buffer = .{};
    defer abi.freeBuffer(report);
    try testing.expectEqual(0, native_test.reclaimApply(engine, &plan_address, &report));
    try expectReply(engine, .arena_collected, &address, 0, "\x00\x00\x00\x00\x01");
    try expectReply(engine, .sync_mode, "\x00" ** 4, 0, ok);
    try expectReply(engine, .sync_mode, "\x01\x00\x00\x00", 3, "\x13\x00\x00\x00SoftModeUnsupported");
    try expectReply(engine, .sync_mode, "\x02\x00\x00\x00", 3, "\x0c\x00\x00\x00InvalidFlags");
    try expectReply(engine, .sync_mode, "\x00", 3, "\x09\x00\x00\x00Malformed");
    try expectReply(engine, .cas, &.{}, 8, "\x10\x00\x00\x00UnknownOperation");
    try testing.expectError(error.OutcomeUnknown, refusal(test_a, engine, 12));
}
