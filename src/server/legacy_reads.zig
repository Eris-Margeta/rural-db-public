//! Bounded legacy read and checkpoint responses on a serialized engine.
const std = @import("std");
const abi = @import("../grove_abi.zig").legacy_server;
const frame = @import("../storage/store_frame.zig");
const wire = @import("../storage/store_payload.zig");
const Reply = @import("legacy_engine.zig").Reply;
const Allocator = std.mem.Allocator;
const Engine = abi.Handle;
const blob_prefix = 2 * @sizeOf(u32);
const rows_per_piece = 16;

pub fn supports(op: frame.Operation) bool {
    return switch (op) {
        .log_durable, .log_read, .is_read_only, .refresh, .stats, .open_report, .checkpoint => true,
        else => false,
    };
}

/// The host serializes the whole dispatch and, on OutcomeUnknown, fences the
/// writer. Native errors keep their ABI code and last-error text.
pub fn dispatch(a: Allocator, engine: *Engine, op: frame.Operation, payload: []const u8) !Reply {
    if (!supports(op)) return makeReply(a, 8, "UnknownOperation", &.{});
    wire.validate(.{ .kind = .request, .operation = op, .number = 1 }, payload) catch |err| switch (err) {
        error.RequestTooLarge => return makeReply(a, 7, "RequestTooLarge", &.{}),
        else => return makeReply(a, 3, "Malformed", &.{}),
    };
    var r = wire.Reader.init(payload);
    switch (op) {
        .log_durable => {
            const node = try r.bytes();
            var mark: u64 = undefined;
            const rc = abi.logDurable(engine, node.ptr, node.len, &mark);
            if (rc != 0) return refusal(a, engine, rc);
            return numberReply(a, mark);
        },
        .log_read => {
            const node = try r.bytes();
            const from = try r.int(u64);
            const limit = try r.int(u64);
            return readLog(a, engine, node, from, limit, frame.max_message_payload);
        },
        .refresh => {
            var generation: u64 = undefined;
            const rc = abi.refresh(engine, &generation);
            if (rc != 0) return refusal(a, engine, rc);
            return numberReply(a, generation);
        },
        .is_read_only => {
            var read_only: i32 = undefined;
            const rc = abi.isReadOnly(engine, &read_only);
            if (rc != 0) return refusal(a, engine, rc);
            return makeReply(a, 0, "", &.{@intFromBool(read_only != 0)});
        },
        .checkpoint => {
            const rc = abi.checkpoint(engine);
            if (rc != 0) return refusal(a, engine, rc);
            return makeReply(a, 0, "", &.{});
        },
        .open_report, .stats => {
            var native: abi.Buffer = .{};
            const rc = if (op == .stats) abi.stats(engine, try r.int(u32), &native) else abi.openReport(engine, &native);
            defer abi.freeBuffer(native);
            if (rc != 0) return refusal(a, engine, rc);
            if (native.len > frame.max_message_payload - blob_prefix) return tooLarge(a);
            const bytes = if (native.ptr) |ptr| ptr[0..native.len] else &.{};
            const out = try a.alloc(u8, blob_prefix + bytes.len);
            writeBlobPrefix(out);
            @memcpy(out[blob_prefix..], bytes);
            return .{ .code = 0, .payload = out };
        },
        else => unreachable,
    }
}

fn readLog(a: Allocator, engine: *Engine, node: []const u8, from: u64, limit: u64, ceiling: usize) !Reply {
    if (ceiling < blob_prefix) return tooLarge(a);
    var remaining: u64 = 0;
    // Native reads handle a zero start before opening the node. Preserve that
    // precedence even when the node argument would fail a durable-mark read.
    if (from != 0) {
        var mark: u64 = undefined;
        const rc = abi.logDurable(engine, node.ptr, node.len, &mark);
        if (rc != 0) return refusal(a, engine, rc);
        if (from <= mark) remaining = @min(limit, mark - from + 1);
    }

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(a);
    try out.ensureTotalCapacityPrecise(a, blob_prefix);
    out.items.len = blob_prefix;
    var next = from;
    while (true) {
        const count = @min(rows_per_piece, remaining);
        var native: abi.Buffer = .{};
        const rc = abi.logRead(engine, node.ptr, node.len, next, count, &native);
        defer abi.freeBuffer(native);
        if (rc != 0) return refusal(a, engine, rc);
        if (native.len > ceiling - out.items.len) return tooLarge(a);
        const bytes = if (native.ptr) |ptr| ptr[0..native.len] else &.{};
        if (count != 0 and bytes.len == 0) return makeReply(a, 10, "Corrupt", &.{});
        const required = out.items.len + bytes.len;
        if (required > out.capacity) {
            const growth = @min(ceiling, out.capacity +| (out.capacity / 2));
            try out.ensureTotalCapacityPrecise(a, @max(required, growth));
        }
        out.appendSliceAssumeCapacity(bytes);
        remaining -= count;
        if (remaining == 0) break;
        // A nonempty suffix fits below the captured mark, so this cannot wrap.
        next += count;
    }
    writeBlobPrefix(out.items);
    return .{ .code = 0, .payload = try out.toOwnedSlice(a) };
}

fn writeBlobPrefix(out: []u8) void {
    out[0..4].* = @splat(0);
    std.mem.writeInt(u32, out[4..8], @intCast(out.len - blob_prefix), .little);
}

fn numberReply(a: Allocator, number: u64) !Reply {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, number, .little);
    return makeReply(a, 0, "", &bytes);
}

fn tooLarge(a: Allocator) !Reply {
    return makeReply(a, 7, "AnswerTooLarge", &.{});
}

fn refusal(a: Allocator, engine: *Engine, code: i32) !Reply {
    if (code == 12) return error.OutcomeUnknown;
    var text: [wire.max_error_text]u8 = undefined;
    const len = @min(abi.lastError(engine, &text, text.len), text.len);
    return makeReply(a, @intCast(code), text[0..len], &.{});
}

fn makeReply(a: Allocator, code: u32, text: []const u8, fields: []const u8) !Reply {
    const out = try a.alloc(u8, 4 + text.len + fields.len);
    std.mem.writeInt(u32, out[0..4], @intCast(text.len), .little);
    @memcpy(out[4..][0..text.len], text);
    @memcpy(out[4 + text.len ..], fields);
    return .{ .code = code, .payload = out };
}

const testing = std.testing;
const test_a = testing.allocator;
const test_io = testing.io;
const native_test = @import("../grove_abi.zig").test_api;
const local_node = "local";
const local_wire = "\x05\x00\x00\x00local";
const invalid_wire = "\x01\x00\x00\x00/";
const missing_wire = "\x07\x00\x00\x00missing";
const at = "2026-12-29T00:00:00Z";

fn openTest(dir: std.Io.Dir) !*Engine {
    var path: [4096]u8 = undefined;
    return abi.openV1(path[0..try dir.realPath(test_io, &path)], local_node);
}

fn request(comptime node_wire: []const u8, from: u64, limit: u64) [node_wire.len + 16]u8 {
    var bytes: [node_wire.len + 16]u8 = undefined;
    @memcpy(bytes[0..node_wire.len], node_wire);
    std.mem.writeInt(u64, bytes[node_wire.len..][0..8], from, .little);
    std.mem.writeInt(u64, bytes[node_wire.len + 8 ..][0..8], limit, .little);
    return bytes;
}

fn expectedReply(engine: *Engine, operation: frame.Operation, bytes: []const u8, code: u32, expected: []const u8) !void {
    const response = try dispatch(test_a, engine, operation, bytes);
    defer response.deinit(test_a);
    try testing.expectEqual(code, response.code);
    try testing.expectEqualSlices(u8, expected, response.payload);
    try wire.validate(.{ .kind = .answer, .operation = operation, .number = 1, .code = code }, response.payload);
}

test "transaction legacy reads concatenate bounded pieces at the durable mark" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const engine = try openTest(tmp.dir);
    defer abi.close(engine);
    for (0..35) |_| {
        var row: abi.Buffer = .{};
        defer abi.freeBuffer(row);
        try testing.expectEqual(0, native_test.append(engine, local_node, local_node.len, "t", 1, at, at.len, "{}", 2, &row));
    }
    var soft: abi.Buffer = .{};
    defer abi.freeBuffer(soft);
    var pending: u64 = 0;
    try testing.expectEqual(0, native_test.appendSoft(engine, local_node, local_node.len, "t", 1, at, at.len, "{}", 2, &soft, &pending));
    try testing.expectEqual(36, pending);
    try expectedReply(engine, .log_durable, local_wire, 0, "\x00\x00\x00\x00\x23\x00\x00\x00\x00\x00\x00\x00");

    var single: abi.Buffer = .{};
    defer abi.freeBuffer(single);
    try testing.expectEqual(0, abi.logRead(engine, local_node, local_node.len, 2, std.math.maxInt(u64), &single));
    const response = try dispatch(test_a, engine, .log_read, &request(local_wire, 2, std.math.maxInt(u64)));
    defer response.deinit(test_a);
    try testing.expectEqual(0, response.code);
    try wire.validate(.{ .kind = .answer, .operation = .log_read, .number = 1 }, response.payload);
    var reader = wire.Reader.init(response.payload);
    try testing.expectEqual(0, (try reader.bytes()).len);
    try testing.expectEqualSlices(u8, single.ptr.?[0..single.len], try reader.bytes());
    try reader.finish();

    const sized = try readLog(test_a, engine, local_node, 2, std.math.maxInt(u64), response.payload.len);
    defer sized.deinit(test_a);
    try testing.expectEqualSlices(u8, response.payload, sized.payload);
    const refused = try readLog(test_a, engine, local_node, 2, std.math.maxInt(u64), response.payload.len - 1);
    defer refused.deinit(test_a);
    try testing.expectEqual(7, refused.code);
    try testing.expectEqualStrings("\x0e\x00\x00\x00AnswerTooLarge", refused.payload);
    try expectedReply(engine, .log_read, &request(local_wire, pending, 1), 0, "\x00" ** 8);
}

test "transaction legacy reads preserve zero, absent, malformed and invalid-node distinctions" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const engine = try openTest(tmp.dir);
    defer abi.close(engine);
    const empty = "\x00" ** 8;
    try expectedReply(engine, .log_read, &request(missing_wire, 1, std.math.maxInt(u64)), 0, empty);
    try expectedReply(engine, .log_read, &request(local_wire, 1, 0), 0, empty);
    try expectedReply(engine, .log_read, &request(local_wire, std.math.maxInt(u64), 100), 0, empty);
    try expectedReply(engine, .log_read, &request(invalid_wire, 0, 0), 3, "\x0d\x00\x00\x00InvalidRecord");
    try expectedReply(engine, .log_read, &request(invalid_wire, 1, 0), 3, "\x0b\x00\x00\x00InvalidNode");
    try expectedReply(engine, .log_durable, invalid_wire, 3, "\x0b\x00\x00\x00InvalidNode");
    try expectedReply(engine, .log_durable, missing_wire, 0, "\x00" ** 12);
    try expectedReply(engine, .log_read, local_wire, 3, "\x09\x00\x00\x00Malformed");
    try expectedReply(engine, .log_append, &.{}, 8, "\x10\x00\x00\x00UnknownOperation");
    try testing.expectError(error.OutcomeUnknown, refusal(test_a, engine, 12));
}

test "transaction legacy reads expose native maintenance and report replies" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const engine = try openTest(tmp.dir);
    defer abi.close(engine);
    try expectedReply(engine, .is_read_only, &.{}, 0, "\x00" ** 5);
    try expectedReply(engine, .checkpoint, &.{}, 0, "\x00" ** 4);
    var generation: u64 = undefined;
    try testing.expectEqual(0, abi.refresh(engine, &generation));
    var expected: [12]u8 = @splat(0);
    std.mem.writeInt(u64, expected[4..12], generation, .little);
    try expectedReply(engine, .refresh, &.{}, 0, &expected);
    try expectedReply(engine, .stats, "\x02\x00\x00\x00", 3, "\x0c\x00\x00\x00InvalidFlags");

    for ([_]frame.Operation{ .stats, .open_report }) |operation| {
        var native: abi.Buffer = .{};
        defer abi.freeBuffer(native);
        const rc = if (operation == .stats) abi.stats(engine, 1, &native) else abi.openReport(engine, &native);
        try testing.expectEqual(0, rc);
        const response = try dispatch(test_a, engine, operation, if (operation == .stats) "\x01\x00\x00\x00" else &.{});
        defer response.deinit(test_a);
        try testing.expectEqual(0, response.code);
        var reader = wire.Reader.init(response.payload);
        try testing.expectEqual(0, (try reader.bytes()).len);
        try testing.expectEqualSlices(u8, native.ptr.?[0..native.len], try reader.bytes());
        try reader.finish();
    }
}
