//! RU-05 reclaim plan affinity. One server-wide Plans instance is serialized
//! with its engine and the registry's active connection generation. A plan's
//! native content hash identifies its bytes, while the issuing connection
//! determines who may use it.

const std = @import("std");
const abi = @import("../grove_abi.zig").legacy_server;
const frame = @import("../storage/store_frame.zig");
const wire = @import("../storage/store_payload.zig");
const legacy = @import("legacy_engine.zig");
const Allocator = std.mem.Allocator;

pub const Engine = legacy.Engine;
pub const Reply = legacy.Reply;
const Hash = [34]u8;
const mismatch = 6;
const unknown = 12;

const Plan = struct {
    engine: *Engine,
    connection: u64,
    hash: Hash,
};

pub const Plans = struct {
    current: ?Plan = null,

    pub fn dispatch(self: *Plans, a: Allocator, engine: *Engine, connection: u64, op: frame.Operation, payload: []const u8) !Reply {
        if (connection == 0) return error.Replaced;
        if (op != .reclaim_plan and op != .reclaim_apply) return reply(a, 8, "UnknownOperation", &.{}, &.{});
        wire.validate(.{ .kind = .request, .operation = op, .number = 1 }, payload) catch |err| switch (err) {
            error.RequestTooLarge => return reply(a, 7, "RequestTooLarge", &.{}, &.{}),
            else => return reply(a, 3, "Malformed", &.{}, &.{}),
        };

        var reader = wire.Reader.init(payload);
        switch (op) {
            .reclaim_plan => {
                const classes = try reader.int(u32);
                const addresses = try reader.limitedBytes(wire.max_reclaim_addresses * @sizeOf(Hash));
                return self.plan(a, engine, connection, classes, addresses);
            },
            .reclaim_apply => return self.apply(a, engine, connection, try reader.hash()),
            else => unreachable,
        }
    }

    /// The caller drops only this generation's resources. A late teardown of
    /// a replaced connection cannot revoke the replacement's plan.
    pub fn disconnect(self: *Plans, engine: *Engine, connection: u64) void {
        const issued = self.current orelse return;
        if (issued.engine != engine or issued.connection != connection) return;
        self.forget(engine);
    }

    fn forget(self: *Plans, engine: *Engine) void {
        self.current = null;
        abi.forgetPlan(engine);
    }

    fn plan(self: *Plans, a: Allocator, engine: *Engine, connection: u64, classes: u32, addresses: []const u8) !Reply {
        if (self.current) |issued| if (issued.engine != engine) return error.WrongStore;
        var native: abi.Buffer = .{};
        defer abi.freeBuffer(native);
        var hash: Hash = undefined;
        const code = abi.reclaimPlan(engine, classes, if (addresses.len == 0) null else addresses.ptr, addresses.len / @sizeOf(Hash), &native, &hash);
        if (code == unknown) {
            self.forget(engine);
            return error.OutcomeUnknown;
        }
        if (code != 0) return refusal(a, engine, code);

        // Native success replaced whichever plan was cached. Install its
        // new affinity only after constructing an emittable answer.
        self.current = null;
        defer if (self.current == null) abi.forgetPlan(engine);
        if (native.len > frame.max_message_payload - 8 - hash.len)
            return reply(a, 7, "AnswerTooLarge", &.{}, &.{});
        const result = try reply(a, 0, "", json(native), &hash);
        self.current = .{ .engine = engine, .connection = connection, .hash = hash };
        return result;
    }

    fn apply(self: *Plans, a: Allocator, engine: *Engine, connection: u64, hash: *const Hash) !Reply {
        const issued = self.current orelse return reply(a, mismatch, "CasMismatch", &.{}, &.{});
        if (issued.engine != engine or issued.connection != connection or !std.meta.eql(issued.hash, hash.*))
            return reply(a, mismatch, "CasMismatch", &.{}, &.{});

        var native: abi.Buffer = .{};
        defer abi.freeBuffer(native);
        const code = abi.reclaimApply(engine, hash, &native);
        if (code == unknown) {
            self.forget(engine);
            return error.OutcomeUnknown;
        }
        if (code == mismatch) self.forget(engine);
        if (code != 0) return refusal(a, engine, code);
        self.forget(engine);
        // Native apply consumed the plan and may have collected data. A
        // failure to construct the report must not imply a definite refusal.
        return reply(a, 0, "", json(native), &.{}) catch error.OutcomeUnknown;
    }
};

fn json(native: abi.Buffer) []const u8 {
    return if (native.ptr) |ptr| ptr[0..native.len] else &.{};
}

fn refusal(a: Allocator, engine: *Engine, code: i32) !Reply {
    var reason: [wire.max_error_text]u8 = undefined;
    const len = abi.lastError(engine, &reason, reason.len);
    return reply(a, @intCast(code), reason[0..@min(len, reason.len)], &.{}, &.{});
}

fn reply(a: Allocator, code: u32, reason: []const u8, data: []const u8, tail: []const u8) !Reply {
    const length_prefix: usize = if (code == 0) 4 else 0;
    if (data.len > frame.max_message_payload - (4 + length_prefix + reason.len + tail.len))
        return error.AnswerTooLarge;
    const bytes = try a.alloc(u8, 4 + reason.len + length_prefix + data.len + tail.len);
    std.mem.writeInt(u32, bytes[0..4], @intCast(reason.len), .little);
    @memcpy(bytes[4..][0..reason.len], reason);
    if (code == 0) {
        const fields = bytes[4 + reason.len ..];
        std.mem.writeInt(u32, fields[0..4], @intCast(data.len), .little);
        @memcpy(fields[4..][0..data.len], data);
        @memcpy(fields[4 + data.len ..], tail);
    }
    return .{ .code = code, .payload = bytes };
}

const testing = std.testing;
const test_allocator = testing.allocator;
const test_io = testing.io;

fn engineIn(directory: std.Io.Dir) !*Engine {
    var path: [4096]u8 = undefined;
    return legacy.open(path[0..try directory.realPath(test_io, &path)], "local");
}

fn put(engine: *Engine, bytes: []const u8) !Hash {
    var hash: Hash = undefined;
    try testing.expectEqual(@as(i32, 0), abi.arenaPut(engine, bytes.ptr, bytes.len, &hash));
    return hash;
}

fn has(engine: *Engine, hash: *const Hash, want: bool) !void {
    var found: i32 = undefined;
    try testing.expectEqual(@as(i32, 0), abi.arenaHas(engine, hash, &found));
    try testing.expectEqual(want, found != 0);
}

fn planRequest(hash: Hash) [8 + @sizeOf(Hash)]u8 {
    var raw: [8 + @sizeOf(Hash)]u8 = undefined;
    std.mem.writeInt(u32, raw[0..4], 1, .little);
    std.mem.writeInt(u32, raw[4..8], @sizeOf(Hash), .little);
    raw[8..].* = hash;
    return raw;
}

fn issuePlan(plans: *Plans, engine: *Engine, conn: u64, hash: Hash) !Hash {
    const plan_reply = try plans.dispatch(test_allocator, engine, conn, .reclaim_plan, &planRequest(hash));
    defer plan_reply.deinit(test_allocator);
    try expectCode(.reclaim_plan, plan_reply, 0, "");
    var r = wire.Reader.init(plan_reply.payload);
    _ = try r.bytes();
    const data = try r.bytes();
    const plan_hash = (try r.hash()).*;
    try r.finish();
    try testing.expectEqual(plan_hash, @import("../storage/arena.zig").blake3Multihash(data));
    try testing.expect(std.mem.indexOf(u8, data, "\"arena\":[{") != null);
    return plan_hash;
}

fn expectCode(op: frame.Operation, result: Reply, code: u32, text: []const u8) !void {
    try testing.expectEqual(code, result.code);
    try wire.validate(.{ .kind = .answer, .operation = op, .number = 1, .code = result.code }, result.payload);
    var r = wire.Reader.init(result.payload);
    try testing.expectEqualStrings(text, try r.bytes());
}

fn refused(plans: *Plans, engine: *Engine, conn: u64, plan_hash: *const Hash) !void {
    const result = try plans.dispatch(test_allocator, engine, conn, .reclaim_apply, plan_hash);
    defer result.deinit(test_allocator);
    try expectCode(.reclaim_apply, result, mismatch, "CasMismatch");
}

test "transaction legacy reclaim matching hash still requires the latest issuing connection" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const engine = try engineIn(tmp.dir);
    defer legacy.close(engine);
    var plans: Plans = .{};
    const first = 41;
    const second = 42;

    const blob = try put(engine, "reclaimable");
    const plan_a = try issuePlan(&plans, engine, first, blob);
    try refused(&plans, engine, second, &plan_a);
    var wrong = plan_a;
    wrong[2] ^= 1;
    try refused(&plans, engine, first, &wrong);
    try has(engine, &blob, true);

    const plan_b = try issuePlan(&plans, engine, second, blob);
    try testing.expectEqual(plan_a, plan_b);
    try refused(&plans, engine, first, &plan_a);
    plans.disconnect(engine, first);
    try has(engine, &blob, true);

    const result = try plans.dispatch(test_allocator, engine, second, .reclaim_apply, &plan_b);
    defer result.deinit(test_allocator);
    try expectCode(.reclaim_apply, result, 0, "");
    var r = wire.Reader.init(result.payload);
    _ = try r.bytes();
    try testing.expect(std.mem.indexOf(u8, try r.bytes(), "\"arena_removed\":1") != null);
    try r.finish();
    try has(engine, &blob, false);
    try refused(&plans, engine, second, &plan_b);
}

test "transaction legacy reclaim disconnect clears native plan and dedup put still revokes a plan" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const engine = try engineIn(tmp.dir);
    defer legacy.close(engine);
    var plans: Plans = .{};
    const blob = try put(engine, "keep through reconnect");
    const old = try issuePlan(&plans, engine, 1, blob);
    plans.disconnect(engine, 1);
    try refused(&plans, engine, 2, &old);
    // Inspect the native ABI directly to distinguish clearing its cache from
    // merely hiding a stale plan at the transport boundary.
    var raw: abi.Buffer = .{};
    defer abi.freeBuffer(raw);
    try testing.expectEqual(@as(i32, mismatch), abi.reclaimApply(engine, &old, &raw));
    try has(engine, &blob, true);

    const latest = try issuePlan(&plans, engine, 2, blob);
    try testing.expectEqual(old, latest);
    try testing.expectEqual(blob, try put(engine, "keep through reconnect"));
    try refused(&plans, engine, 2, &latest);
    try has(engine, &blob, true);
}

test "transaction legacy reclaim unreturnable plans are forgotten and lost reports stay uncertain" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const engine = try engineIn(tmp.dir);
    defer legacy.close(engine);
    var plans: Plans = .{};
    const blob = try put(engine, "reply buffer failure");
    const first = try issuePlan(&plans, engine, 1, blob);
    var failing_plan = testing.FailingAllocator.init(test_allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, plans.dispatch(failing_plan.allocator(), engine, 2, .reclaim_plan, &planRequest(blob)));
    try refused(&plans, engine, 1, &first);
    try refused(&plans, engine, 2, &first);
    try has(engine, &blob, true);

    const next = try issuePlan(&plans, engine, 2, blob);
    var failing_report = testing.FailingAllocator.init(test_allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutcomeUnknown, plans.dispatch(failing_report.allocator(), engine, 2, .reclaim_apply, &next));
    try has(engine, &blob, false);
    try refused(&plans, engine, 2, &next);
}
