//! Neutral C ABI fields over RUR1. Arguments are in native order after the
//! engine pointer. Encoding owns the exact request before the caller can
//! clear or assign any aliased output.

const std = @import("std");
const frame = @import("../storage/store_frame.zig");
const wire = @import("../storage/store_payload.zig");
const Allocator = std.mem.Allocator;
const Hash = [34]u8;
const Leaf = [48]u8;
const absent_hash: Hash = @splat(0);
const max = frame.max_message_payload;
const mismatch = 6;

const Encoder = struct {
    out: ?[]u8 = null,
    used: usize = 0,

    /// The sizing pass never reads the bytes in the variable-length fields.
    fn reserve(self: *Encoder, size: usize) !?[]u8 {
        if (size > max - self.used) return error.RequestTooLarge;
        const start = self.used;
        self.used += size;
        return if (self.out) |buffer| buffer[start..self.used] else null;
    }

    fn int(self: *Encoder, comptime T: type, value: T) !void {
        if (try self.reserve(@sizeOf(T))) |out|
            std.mem.writeInt(T, out[0..@sizeOf(T)], value, .little);
    }

    fn raw(self: *Encoder, value: []const u8) !void {
        if (try self.reserve(value.len)) |out| @memcpy(out, value);
    }

    fn bytes(self: *Encoder, ptr: ?[*]const u8, len: usize) !void {
        if (len > max) return error.RequestTooLarge;
        if (len != 0 and ptr == null) return error.InvalidPath;
        try self.int(u32, @intCast(len));
        if (try self.reserve(len)) |out|
            if (len != 0) @memcpy(out, ptr.?[0..len]);
    }

    fn optionalHash(self: *Encoder, value: ?*const Hash) !void {
        try self.int(u8, @intFromBool(value != null));
        try self.raw(value orelse &absent_hash);
    }
};

pub fn encode(a: Allocator, comptime op: frame.Operation, args: anytype, life: [16]u8) ![]u8 {
    var sizing: Encoder = .{};
    try write(&sizing, op, args, life);
    const out = try a.alloc(u8, sizing.used);
    errdefer a.free(out);
    var encoder: Encoder = .{ .out = out };
    try write(&encoder, op, args, life);
    try wire.validate(.{ .kind = .request, .operation = op, .number = 1 }, out);
    return out;
}

fn write(e: *Encoder, comptime op: frame.Operation, x: anytype, life: [16]u8) !void {
    switch (op) {
        .map_empty, .barrier, .checkpoint, .open_report, .refresh, .is_read_only => {},
        .arena_get => {
            try e.raw(x[0]);
            try e.int(u8, @intFromBool(x[1] != 0));
            try e.int(u64, x[2]);
            try e.int(u64, x[3]);
        },
        .arena_has, .arena_sealed_meta, .arena_collected, .map_fork, .map_len, .reclaim_apply => try e.raw(x[0]),
        .arena_put_sealed => {
            if (x[1] > wire.max_blob_bytes) return error.BlobTooLarge;
            if (x[3] == 0 or x[3] > wire.max_key_id) return error.InvalidSealedMeta;
            try e.bytes(x[0], x[1]);
            try e.bytes(x[2], x[3]);
            try e.int(u64, x[4]);
        },
        .arena_redact, .arena_import_redaction, .map_diff => {
            try e.raw(x[0]);
            try e.raw(x[1]);
        },
        .map_get, .map_list, .map_list_entries, .map_set, .map_get_sealed => {
            if (x[2] > 4096) return error.InvalidPath;
            if (op == .map_get_sealed) try e.raw(x[0]) else try e.int(u64, x[0]);
            try e.bytes(x[1], x[2]);
            if (op == .map_set) try e.raw(x[3]);
        },
        .map_seal, .map_drop => try e.int(u64, x[0]),
        .log_append, .log_append_soft => {
            // GROVE v1 receipt body and field widths.
            if (x[7] > 16_384) return error.FieldTooLarge;
            if (x[1] > 32 or x[3] > 32 or x[5] > 20) return error.InvalidRecord;
            try e.bytes(x[0], x[1]);
            try e.bytes(x[2], x[3]);
            try e.bytes(x[4], x[5]);
            try e.bytes(x[6], x[7]);
        },
        .log_wait, .log_durable, .log_read, .log_head, .log_import => {
            if (x[1] > 32) return error.InvalidNode;
            try e.bytes(x[0], x[1]);
            switch (op) {
                .log_wait => {
                    try e.int(u64, x[2]);
                    try e.raw(&life);
                },
                .log_read => {
                    try e.int(u64, x[2]);
                    try e.int(u64, x[3]);
                },
                .log_import => try e.bytes(x[2], x[3]),
                else => {},
            }
        },
        .cas, .get_key => {
            if (x[1] > 512) return error.InvalidKey;
            try e.bytes(x[0], x[1]);
            if (op == .cas) {
                try e.optionalHash(x[2]);
                try e.raw(x[3]);
            }
        },
        .cas_all => {
            const count = x[1];
            if (count == 0 or count > wire.max_swaps) return error.InvalidRecord;
            const ptr = if (comptime @typeInfo(@TypeOf(x[0])) == .optional)
                x[0] orelse return error.InvalidPath
            else
                x[0];
            try e.int(u8, @intCast(count));
            for (ptr[0..count]) |*swap| {
                if (swap.key_len > 512) return error.InvalidKey;
                try e.bytes(swap.key, swap.key_len);
                try e.optionalHash(if (swap.has_expected != 0) &swap.expected else null);
                try e.optionalHash(if (swap.has_new != 0) &swap.new else null);
            }
        },
        .scan => {
            if (x[2] > 512) return error.InvalidScan;
            try e.int(u32, x[0]);
            try e.bytes(x[1], x[2]);
            try e.int(u32, x[3]);
            try e.int(u64, x[4].*);
        },
        .reclaim_plan => {
            if (x[2] > wire.max_reclaim_addresses) return error.LimitExceeded;
            try e.int(u32, x[0]);
            try e.bytes(x[1], x[2] * @sizeOf(Hash));
        },
        .stats, .sync_mode => try e.int(u32, x[0]),
        else => return error.UnknownOperation,
    }
}

const Decoded = struct {
    number: u64 = 0,
    found: bool = false,
    hash: Hash = @splat(0),
    leaf: Leaf = @splat(0),
    bytes: []const u8 = "",
};

/// The reason envelope was already parsed by the transport. Decode into
/// locals and acquire buffer ownership before writing any ABI outputs.
/// Failure clears every output except the in/out scan generation.
pub fn outputs(comptime op: frame.Operation, args: anytype, code: u32, result: []const u8) !void {
    errdefer assign(op, args, .{}, null, false);
    if (result.len > max - 4 or code > 12) return error.Malformed;
    if (code != 0 and !(code == mismatch and (op == .cas or op == .cas_all))) {
        if (result.len != 0) return error.Malformed;
        assign(op, args, .{}, null, false);
        return;
    }
    const decoded = try decode(op, code, result);
    if (op == .cas_all and code == mismatch and decoded.number >= args[1]) return error.Malformed;
    const owned = if (decoded.bytes.len != 0) try std.heap.smp_allocator.dupe(u8, decoded.bytes) else null;
    assign(op, args, decoded, owned, code == 0);
}

fn decode(comptime op: frame.Operation, code: u32, result: []const u8) !Decoded {
    var r = wire.Reader.init(result);
    var decoded: Decoded = .{};
    switch (op) {
        .arena_get => decoded.bytes = try r.limitedBytes(wire.max_blob_bytes),
        .arena_has, .arena_collected, .is_read_only => decoded.found = try r.boolean(),
        .arena_put_sealed, .map_empty, .map_seal => decoded.hash = (try r.hash()).*,
        .arena_sealed_meta => {
            decoded.found = try r.boolean();
            decoded.number = try r.int(u64);
            decoded.bytes = try r.limitedBytes(wire.max_key_id);
            if (decoded.found) {
                if (decoded.bytes.len == 0) return error.Malformed;
            } else if (decoded.number != 0 or decoded.bytes.len != 0) return error.Malformed;
        },
        .map_get, .map_get_sealed => {
            if (try r.optionalLeaf()) |leaf| {
                decoded.found = true;
                decoded.leaf = leaf.*;
            }
        },
        .map_fork, .map_len, .log_durable, .log_head, .log_import, .refresh => decoded.number = try r.int(u64),
        .map_list, .map_list_entries, .map_diff, .log_read, .reclaim_apply, .stats, .open_report => decoded.bytes = try r.bytes(),
        .log_append, .log_append_soft => {
            decoded.bytes = try r.limitedBytes(3 << 20);
            if (op == .log_append_soft) decoded.number = try r.int(u64);
        },
        .cas, .cas_all, .get_key => {
            if (op == .cas_all) {
                decoded.number = try r.int(u64);
                if (decoded.number >= wire.max_swaps or (code == 0 and decoded.number != 0)) return error.Malformed;
            }
            if (try r.optionalHash()) |hash| {
                if (op != .get_key and code == 0) return error.Malformed;
                decoded.found = true;
                decoded.hash = hash.*;
            }
        },
        .scan => {
            decoded.number = try r.int(u64);
            decoded.bytes = try r.bytes();
            decoded.found = try r.boolean();
        },
        .reclaim_plan => {
            decoded.bytes = try r.bytes();
            decoded.hash = (try r.hash()).*;
        },
        .arena_redact, .arena_import_redaction, .map_set, .map_drop, .log_wait, .barrier, .checkpoint, .sync_mode => {},
        else => return error.UnknownOperation,
    }
    try r.finish();
    return decoded;
}

fn assignBuffer(out: anytype, owned: ?[]u8) void {
    out.* = if (owned) |bytes| .{ .ptr = bytes.ptr, .len = bytes.len } else .{ .ptr = null, .len = 0 };
}

fn assign(comptime op: frame.Operation, x: anytype, value: Decoded, owned: ?[]u8, replace_generation: bool) void {
    const found: i32 = @intFromBool(value.found);
    switch (op) {
        .arena_get => assignBuffer(x[4], owned),
        .arena_has, .arena_collected => x[1].* = found,
        .arena_put_sealed => x[5].* = value.hash,
        .arena_sealed_meta => {
            x[1].* = found;
            x[2].* = value.number;
            assignBuffer(x[3], owned);
        },
        .map_empty => x[0].* = value.hash,
        .map_seal => x[1].* = value.hash,
        .map_fork, .map_len => x[1].* = value.number,
        .map_get, .map_get_sealed => {
            x[3].* = found;
            x[4].* = value.leaf;
        },
        .map_list, .map_list_entries => assignBuffer(x[3], owned),
        .map_diff => assignBuffer(x[2], owned),
        .stats => assignBuffer(x[1], owned),
        .log_append, .log_append_soft => {
            assignBuffer(x[8], owned);
            if (op == .log_append_soft) x[9].* = value.number;
        },
        .log_durable, .log_head => x[2].* = value.number,
        .log_read => assignBuffer(x[4], owned),
        .log_import => x[4].* = value.number,
        .cas => {
            x[4].* = found;
            x[5].* = value.hash;
        },
        .cas_all => {
            x[2].* = value.number;
            x[3].* = found;
            x[4].* = value.hash;
        },
        .get_key => {
            x[2].* = found;
            x[3].* = value.hash;
        },
        .scan => {
            assignBuffer(x[5], owned);
            x[6].* = found;
            if (replace_generation) x[4].* = value.number;
        },
        .reclaim_plan => {
            x[4].* = value.hash;
            assignBuffer(x[3], owned);
        },
        .reclaim_apply => assignBuffer(x[1], owned),
        .open_report => assignBuffer(x[0], owned),
        .refresh => x[0].* = value.number,
        .is_read_only => x[0].* = found,
        else => {},
    }
}

const testing = std.testing;
const test_life: [16]u8 = @splat(1);
const hash_a: Hash = [2]u8{ 0x1e, 0x20 } ++ [1]u8{2} ** 32;
const hash_b: Hash = [2]u8{ 0x12, 0x20 } ++ [1]u8{3} ** 32;
const TestBuf = extern struct { ptr: ?[*]u8 = null, len: usize = 0 };
const TestSwap = extern struct {
    key: ?[*]const u8,
    key_len: usize,
    has_expected: i32,
    expected: Hash,
    has_new: i32,
    new: Hash,
};

fn testRequest(comptime op: frame.Operation, args: anytype) ![]u8 {
    return encode(testing.allocator, op, args, test_life);
}

fn release(out: TestBuf) void {
    if (out.ptr) |ptr| std.heap.smp_allocator.free(ptr[0..out.len]);
}

test "transaction legacy C fields preserve aliased CAS input and decode mismatch" {
    var shared = hash_a;
    var found: i32 = -1;
    const args = .{ "key", @as(usize, 3), @as(?*const Hash, null), &shared, &found, &shared };
    const request = try testRequest(.cas, args);
    defer testing.allocator.free(request);
    try outputs(.cas, args, mismatch, &([1]u8{1} ++ hash_b));
    var r = wire.Reader.init(request);
    try testing.expectEqualStrings("key", try r.bytes());
    try testing.expectEqual(@as(?*const Hash, null), try r.optionalHash());
    try testing.expectEqual(hash_a, (try r.hash()).*);
    try r.finish();
    try testing.expectEqual(hash_b, shared);
    try testing.expectEqual(@as(i32, 1), found);

    // Rejection does not leave a stale current value, even after malformed
    // partial results. The aliased request remains owned by the caller.
    try testing.expectError(error.Malformed, outputs(.cas, args, mismatch, &.{1}));
    try testing.expectEqual(absent_hash, shared);
    try testing.expectEqual(@as(i32, 0), found);
}

test "transaction legacy C fields preflight oversized and null inputs before allocating" {
    const no_data: ?[*]const u8 = null;
    const huge = std.math.maxInt(usize);
    var out: TestBuf = .{};
    var head: u64 = 123;
    var plan: Hash = undefined;
    try testing.expectError(error.RequestTooLarge, encode(testing.failing_allocator, .log_import, .{
        "node", @as(usize, 4), no_data, huge, &head,
    }, test_life));
    try testing.expectError(error.InvalidPath, encode(testing.failing_allocator, .log_import, .{
        "node", @as(usize, 4), no_data, @as(usize, 1), &head,
    }, test_life));
    try testing.expectError(error.LimitExceeded, encode(testing.failing_allocator, .reclaim_plan, .{
        @as(u32, 1), no_data, huge, &out, &plan,
    }, test_life));
    try testing.expectError(error.InvalidRecord, encode(testing.failing_allocator, .cas_all, .{
        @as(?[*]const TestSwap, null), wire.max_swaps + 1,
    }, test_life));
    try testing.expectError(error.OutOfMemory, encode(testing.failing_allocator, .log_head, .{
        "node", @as(usize, 4), &head,
    }, test_life));
    try testing.expectEqual(@as(u64, 123), head);

    // Individually legal lengths exceed the complete frame budget. The
    // encoder must reject without allocating or dereferencing the byte data.
    try testing.expectError(error.RequestTooLarge, encode(testing.failing_allocator, .log_import, .{
        "node", @as(usize, 4), "x", @as(usize, max), &head,
    }, test_life));
}

test "transaction legacy C fields log wait life, scan generation, and owned ABI buffers" {
    const wait = try testRequest(.log_wait, .{ "node", @as(usize, 4), @as(u64, 17) });
    defer testing.allocator.free(wait);
    var wait_reader = wire.Reader.init(wait);
    try testing.expectEqualStrings("node", try wait_reader.bytes());
    try testing.expectEqual(@as(u64, 17), try wait_reader.int(u64));
    try testing.expectEqual(test_life, (try wait_reader.id()).*);
    try wait_reader.finish();

    var generation: u64 = 7;
    var records: TestBuf = .{};
    var more: i32 = -1;
    const scan_args = .{ @as(u32, 2), "p", @as(usize, 1), @as(u32, 20), &generation, &records, &more };
    const request = try testRequest(.scan, scan_args);
    defer testing.allocator.free(request);
    var r = wire.Reader.init(request);
    try testing.expectEqual(@as(u32, 2), try r.int(u32));
    try testing.expectEqualStrings("p", try r.bytes());
    try testing.expectEqual(@as(u32, 20), try r.int(u32));
    try testing.expectEqual(@as(u64, 7), try r.int(u64));
    try r.finish();

    try outputs(.scan, scan_args, 3, "");
    try testing.expectEqual(@as(u64, 7), generation);
    try testing.expectEqual(@as(i32, 0), more);
    try testing.expectEqual(TestBuf{}, records);
    try testing.expectError(error.Malformed, outputs(.scan, scan_args, 0, "\x08\x00\x00\x00\x00\x00\x00\x00\x01"));
    try testing.expectEqual(@as(u64, 7), generation);
    try outputs(.scan, scan_args, 0, "\x08\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00row\x01");
    defer release(records);
    try testing.expectEqual(@as(u64, 8), generation);
    try testing.expectEqual(@as(i32, 1), more);
    try testing.expectEqualStrings("row", records.ptr.?[0..records.len]);
}

test "transaction legacy C fields CAS_ALL and reclaim use native counts and output order" {
    const swaps = [_]TestSwap{
        .{ .key = "a", .key_len = 1, .has_expected = -1, .expected = hash_a, .has_new = 0, .new = hash_b },
        .{ .key = "b", .key_len = 1, .has_expected = 0, .expected = hash_b, .has_new = 2, .new = hash_a },
    };
    var index: u64 = 9;
    var current: Hash = undefined;
    var found: i32 = -1;
    const args = .{ @as([*]const TestSwap, &swaps), @as(usize, swaps.len), &index, &found, &current };
    const request = try testRequest(.cas_all, args);
    defer testing.allocator.free(request);
    var r = wire.Reader.init(request);
    try testing.expectEqual(@as(u8, 2), try r.swapCount());
    const first = try r.swap();
    const second = try r.swap();
    try r.finish();
    try testing.expectEqualStrings("a", first.key);
    try testing.expectEqual(hash_a, first.expected.?.*);
    try testing.expectEqual(null, first.new);
    try testing.expectEqualStrings("b", second.key);
    try testing.expectEqual(null, second.expected);
    try testing.expectEqual(hash_a, second.new.?.*);
    try outputs(.cas_all, args, mismatch, &("\x01\x00\x00\x00\x00\x00\x00\x00\x01".* ++ hash_b));
    try testing.expectEqual(@as(u64, 1), index);
    try testing.expectEqual(@as(i32, 1), found);
    try testing.expectEqual(hash_b, current);

    const files = hash_a ++ hash_b;
    var buf: TestBuf = .{};
    var plan_hash: Hash = @splat(0);
    const plan_args = .{ @as(u32, 3), @as([*]const u8, &files), @as(usize, 2), &buf, &plan_hash };
    const plan = try testRequest(.reclaim_plan, plan_args);
    defer testing.allocator.free(plan);
    r = wire.Reader.init(plan);
    try testing.expectEqual(@as(u32, 3), try r.int(u32));
    try testing.expectEqualSlices(u8, &files, try r.bytes());
    try r.finish();
    try outputs(.reclaim_plan, plan_args, 0, &("\x02\x00\x00\x00{}".* ++ hash_b));
    defer release(buf);
    try testing.expectEqualStrings("{}", buf.ptr.?[0..buf.len]);
    try testing.expectEqual(hash_b, plan_hash);
}
