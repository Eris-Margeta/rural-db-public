//! RU-05 §6.3 compare-and-swap. The host holds one engine turn across replay,
//! preflight, synced placement, the ABI call and completion. No swap or
//! receipt group may interleave with that turn.

const std = @import("std");
const abi = @import("../grove_abi.zig").legacy_server;
const frame = @import("../storage/store_frame.zig");
const wire = @import("../storage/store_payload.zig");
const receipt_log = @import("../storage/receipt_log.zig");
const legacy = @import("legacy_engine.zig");
const recovery = @import("request_recovery.zig");
const journal = @import("request_journal.zig");
const Allocator = std.mem.Allocator;

pub const Engine = legacy.Engine;
pub const Reply = legacy.Reply;

const mismatch = 6;
const unknown = 12;
const max_result = 8 + 1 + @sizeOf(journal.Hash);

/// The enclosing host supplies a replay decision for the exact operation,
/// request bytes and client number. An error.OutcomeUnknown must fence the
/// server without sending an answer.
pub fn dispatch(
    a: Allocator,
    engine: *Engine,
    state: *recovery.State,
    log: *journal.Journal,
    who: journal.Number,
    op: frame.Operation,
    payload: []const u8,
    replay: recovery.Replay,
) !Reply {
    if (op != .cas and op != .cas_all) return reply(a, 8, "UnknownOperation", &.{});
    wire.validate(.{ .kind = .request, .operation = op, .number = who.number }, payload) catch |err| switch (err) {
        error.RequestTooLarge => return reply(a, 7, "RequestTooLarge", &.{}),
        else => return reply(a, 3, "Malformed", &.{}),
    };
    if (state.failed or log.poisoned) return error.OutcomeUnknown;
    if (!state.ready) return error.RecoveryRequired;
    const result_len: usize = if (op == .cas_all) max_result else max_result - 8;
    var result: [max_result]u8 = @splat(0);
    switch (replay) {
        .swap_done => return reply(a, 0, "", result[0..result_len]),
        .in_doubt => return reply(a, unknown, "RequestInDoubt", &.{}),
        .waiting => return error.RequestPending,
        .row_receipt => return error.RequestReused,
        .fresh, .retry => {},
    }
    if (state.open_swap != null) return error.RequestPending;

    var reader = wire.Reader.init(payload);
    var input: [journal.max_swaps]journal.Swap = undefined;
    const count: usize = if (op == .cas_all) try reader.swapCount() else 1;
    const swaps = input[0..count];
    for (swaps) |*swap| {
        const raw: wire.Reader.Swap = if (op == .cas_all) try reader.swap() else .{
            .key = try reader.bytes(),
            .expected = try reader.optionalHash(),
            .new = try reader.hash(),
        };
        swap.* = .{
            .key = raw.key,
            .expected = optional(raw.expected),
            .new = optional(raw.new),
        };
    }

    var place = true;
    for (swaps) |swap| {
        switch (read(engine, swap.key)) {
            .value => |value| if (!std.meta.eql(value, swap.expected)) {
                place = false;
                break;
            },
            .refusal => |code| {
                if (code == unknown) {
                    state.failed = true;
                    return error.OutcomeUnknown;
                }
                // A structurally invalid key must fail in the ABI call. Any
                // other read failure might be transient, so it cannot justify
                // attempting an unjournaled mutation.
                receipt_log.validateKey(swap.key) catch {
                    if (code == abi.status(error.InvalidKey)) {
                        place = false;
                        break;
                    }
                };
                return refusal(a, engine, code, &.{});
            },
        }
    }

    // The successful answer is fixed-size. Reserve it before a possibly
    // durable swap so allocation failure cannot disguise an applied write.
    const success = if (place) try reply(a, 0, "", result[0..result_len]) else null;
    errdefer if (success) |owned| owned.deinit(a);
    if (place) {
        state.beginSwap(log, .{
            .id = who.id,
            .number = who.number,
            .digest = journal.requestDigest(@intFromEnum(op), payload),
            .swaps = swaps,
        }) catch |err| {
            if (state.failed or log.poisoned) return error.OutcomeUnknown;
            return err;
        };
    }

    const rc = apply(engine, op, swaps, &result);
    if (place) {
        state.finishSwap(log, who, rc) catch {
            state.failed = true;
            return error.OutcomeUnknown;
        };
    } else if (rc == 0 or rc == unknown) {
        // A known mismatch cannot succeed while the caller owns the engine
        // turn. Treat a broken serialization contract as an uncertain result.
        state.failed = true;
        return error.OutcomeUnknown;
    }
    if (rc == 0) return success.?;
    const answer = try refusal(a, engine, rc, if (rc == mismatch) result[0..result_len] else &.{});
    if (success) |owned| owned.deinit(a);
    return answer;
}

fn apply(engine: *Engine, op: frame.Operation, swaps: []const journal.Swap, result: *[max_result]u8) u32 {
    var index: u64 = 0;
    var found: i32 = 0;
    var current: journal.Hash = @splat(0);
    const rc: i32 = if (op == .cas) single: {
        const swap = &swaps[0];
        break :single abi.cas(engine, swap.key.ptr, swap.key.len, if (swap.expected) |*value| value else null, if (swap.new) |*value| value else unreachable, &found, &current);
    } else all: {
        var native: [journal.max_swaps]abi.Swap = undefined;
        for (swaps, native[0..swaps.len]) |swap, *target| {
            target.* = .{
                .key = swap.key.ptr,
                .key_len = swap.key.len,
                .has_expected = @intFromBool(swap.expected != null),
                .expected = swap.expected orelse @splat(0),
                .has_new = @intFromBool(swap.new != null),
                .new = swap.new orelse @splat(0),
            };
        }
        break :all abi.casAll(engine, &native, swaps.len, &index, &found, &current);
    };
    if (rc == mismatch) {
        const start: usize = if (op == .cas_all) 8 else 0;
        if (op == .cas_all) std.mem.writeInt(u64, result[0..8], index, .little);
        result[start] = @intFromBool(found != 0);
        if (found != 0) result[start + 1 ..][0..@sizeOf(journal.Hash)].* = current;
    }
    return @intCast(rc);
}

const Read = union(enum) { value: ?journal.Hash, refusal: u32 };

fn read(engine: *Engine, key: []const u8) Read {
    var found: i32 = 0;
    var hash: journal.Hash = undefined;
    const rc = abi.getKey(engine, key.ptr, key.len, &found, &hash);
    return if (rc == 0) .{ .value = if (found != 0) hash else null } else .{ .refusal = @intCast(rc) };
}

/// Observe the real engine's current stable values while the recovery owner
/// has exclusive custody. This function does not authorize that custody.
pub fn values(engine: *Engine, swap: journal.SwapBegins, dest: []?journal.Hash) !void {
    if (dest.len != swap.swaps.len or dest.len == 0 or dest.len > journal.max_swaps) return error.Malformed;
    var scratch: [journal.max_swaps]?journal.Hash = undefined;
    for (swap.swaps, scratch[0..dest.len]) |op, *out| {
        switch (read(engine, op.key)) {
            .value => |value| out.* = value,
            .refusal => |code| {
                if (code == unknown) return error.OutcomeUnknown;
                if (code == abi.status(error.InvalidKey)) return error.InvalidKey;
                return error.KeyReadFailed;
            },
        }
    }
    @memcpy(dest, scratch[0..dest.len]);
}

fn optional(hash: ?*const journal.Hash) ?journal.Hash {
    return if (hash) |bytes| bytes.* else null;
}

fn refusal(a: Allocator, engine: *Engine, code: u32, result: []const u8) !Reply {
    var reason: [wire.max_error_text]u8 = undefined;
    const len = abi.lastError(engine, &reason, reason.len);
    return reply(a, code, reason[0..@min(len, reason.len)], result);
}

fn reply(a: Allocator, code: u32, reason: []const u8, result: []const u8) !Reply {
    const bytes = try a.alloc(u8, 4 + reason.len + result.len);
    std.mem.writeInt(u32, bytes[0..4], @intCast(reason.len), .little);
    @memcpy(bytes[4..][0..reason.len], reason);
    @memcpy(bytes[4 + reason.len ..], result);
    return .{ .code = code, .payload = bytes };
}

const testing = std.testing;
const test_allocator = testing.allocator;
const test_io = testing.io;
const client: journal.Id = @splat(1);
const life: journal.Id = @splat(2);
const one: journal.Hash = [2]u8{ 0x1e, 0x20 } ++ [1]u8{3} ** 32;
const two: journal.Hash = [2]u8{ 0x12, 0x20 } ++ [1]u8{4} ** 32;
const absent = [1]u8{0} ** 35;
const empty = [1]u8{0} ** 4;

fn le(comptime T: type, number: T) [@sizeOf(T)]u8 {
    var bytes: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &bytes, number, .little);
    return bytes;
}

fn text(comptime bytes: []const u8) [4 + bytes.len]u8 {
    return le(u32, bytes.len) ++ bytes[0..bytes.len].*;
}

fn some(hash: journal.Hash) [35]u8 {
    return [1]u8{1} ++ hash;
}

const Witness = struct {
    engine: *Engine,

    fn current(context: *anyopaque, swap: journal.SwapBegins, dest: []?journal.Hash) anyerror!recovery.Custody {
        const self: *Witness = @ptrCast(@alignCast(context));
        try values(self.engine, swap, dest);
        return .continuous;
    }

    fn row(_: *anyopaque, _: journal.Row) anyerror!recovery.RowEvidence {
        return error.UnexpectedRow;
    }

    fn evidence(self: *Witness) recovery.Evidence {
        return .{ .context = self, .receipt = row, .swapValues = current };
    }
};

fn execute(
    witness: *Witness,
    state: *recovery.State,
    log: *journal.Journal,
    serial: u64,
    op: frame.Operation,
    payload: []const u8,
    code: u32,
    expected: []const u8,
) !void {
    const replay = try state.replay(client, serial, @intFromEnum(op), payload, witness.evidence());
    const reply_bytes = try dispatch(test_allocator, witness.engine, state, log, .{ .id = client, .number = serial }, op, payload, replay);
    defer reply_bytes.deinit(test_allocator);
    try testing.expectEqual(code, reply_bytes.code);
    try testing.expectEqualSlices(u8, expected, reply_bytes.payload);
    try wire.validate(.{ .kind = .answer, .operation = op, .number = serial, .code = code }, reply_bytes.payload);
}

test "transaction legacy swap exact native results and compare refusals without placements" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const engine = try legacy.open(path[0..try tmp.dir.realPath(test_io, &path)], "local");
    defer legacy.close(engine);
    var witness: Witness = .{ .engine = engine };
    var log = try journal.Journal.open(test_allocator, test_io, legacy.dir(engine), legacy.identity(engine), life);
    defer log.close();
    var state = try recovery.State.open(test_allocator, &log, witness.evidence());
    defer state.deinit();
    try state.enroll(&log, client);

    const insert = text("k") ++ absent ++ one;
    try execute(&witness, &state, &log, 1, .cas, &insert, 0, &(empty ++ absent));
    const after_insert = log.end;
    const expect_absent = text("k") ++ absent ++ two;
    try execute(&witness, &state, &log, 2, .cas, &expect_absent, mismatch, &(text("CasMismatch") ++ some(one)));
    const expect_present = text("missing") ++ some(one) ++ two;
    try execute(&witness, &state, &log, 2, .cas, &expect_present, mismatch, &(text("CasMismatch") ++ absent));
    try testing.expectEqual(after_insert, log.end);

    const swap_first = text("k") ++ some(one) ++ some(two);
    const remove_missing = text("missing") ++ some(two) ++ absent;
    const batch_mismatch = [1]u8{2} ++ swap_first ++ remove_missing;
    try execute(&witness, &state, &log, 2, .cas_all, &batch_mismatch, mismatch, &(text("CasMismatch") ++ le(u64, 1) ++ absent));
    const invalid = text("") ++ absent ++ some(two);
    const batch_invalid = [1]u8{2} ++ remove_missing ++ invalid;
    try execute(&witness, &state, &log, 2, .cas_all, &batch_invalid, 3, &text("InvalidKey"));
    try testing.expectEqual(after_insert, log.end);

    const add_new = text("new") ++ absent ++ some(one);
    const batch_success = [1]u8{2} ++ swap_first ++ add_new;
    try execute(&witness, &state, &log, 2, .cas_all, &batch_success, 0, &(empty ++ le(u64, 0) ++ absent));
    const after_batch = log.end;
    // The old single and batch replays remain the original success answers,
    // even though the single's first expected value is now different.
    try execute(&witness, &state, &log, 1, .cas, &insert, 0, &(empty ++ absent));
    try execute(&witness, &state, &log, 2, .cas_all, &batch_success, 0, &(empty ++ le(u64, 0) ++ absent));
    try testing.expectEqual(after_batch, log.end);

    const probe: journal.SwapBegins = .{
        .id = client,
        .number = 2,
        .digest = @splat(0),
        .swaps = &.{ .{ .key = "k" }, .{ .key = "new" }, .{ .key = "missing" } },
    };
    var observed: [3]?journal.Hash = undefined;
    try values(engine, probe, &observed);
    try testing.expectEqualDeep([3]?journal.Hash{ two, one, null }, observed);
    var invalid_values = probe;
    invalid_values.swaps = &.{ .{ .key = "k" }, .{ .key = "" }, .{ .key = "new" } };
    try testing.expectError(error.InvalidKey, values(engine, invalid_values, &observed));
    try testing.expectEqualDeep([3]?journal.Hash{ two, one, null }, observed);
}

test "transaction legacy swap reserves success before placement and strikes native refusal" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const engine = try legacy.open(path[0..try tmp.dir.realPath(test_io, &path)], "local");
    defer legacy.close(engine);
    var witness: Witness = .{ .engine = engine };
    var log = try journal.Journal.open(test_allocator, test_io, legacy.dir(engine), legacy.identity(engine), life);
    defer log.close();
    var state = try recovery.State.open(test_allocator, &log, witness.evidence());
    defer state.deinit();
    try state.enroll(&log, client);

    const insert = text("key") ++ absent ++ one;
    const who: journal.Number = .{ .id = client, .number = 1 };
    const start = log.end;
    var fail = testing.FailingAllocator.init(test_allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, dispatch(fail.allocator(), engine, &state, &log, who, .cas, &insert, .fresh));
    try testing.expectEqual(start, log.end);
    try testing.expectEqualDeep(Read{ .value = null }, read(engine, "key"));

    const duplicated = text("key") ++ absent ++ some(one);
    const batch = [1]u8{2} ++ duplicated ++ duplicated;
    try execute(&witness, &state, &log, 1, .cas_all, &batch, 3, &text("InvalidRecord"));
    try testing.expect(log.end > start);
    try testing.expectEqual(recovery.Replay.retry, try state.replay(client, 1, @intFromEnum(frame.Operation.cas_all), &batch, witness.evidence()));
    try testing.expectEqualDeep(Read{ .value = null }, read(engine, "key"));

    const outcome = try dispatch(test_allocator, engine, &state, &log, who, .cas_all, &batch, .in_doubt);
    defer outcome.deinit(test_allocator);
    try testing.expectEqual(@as(u32, unknown), outcome.code);
    try testing.expectEqualSlices(u8, &text("RequestInDoubt"), outcome.payload);
}

test "transaction legacy swap failed placement writes no key and failed completion recovers one result" {
    const fault = @import("../storage/grove_fault_io.zig");
    const Gate = struct {
        journal_file: *journal.Journal,
        prior_end: u64,
        saw_placement: bool = false,

        fn visit(context: *const anyopaque, point: fault.Point, _: u64) fault.Action {
            const self: *@This() = @ptrCast(@alignCast(@constCast(context)));
            if (point == .memory_publish) {
                self.saw_placement = self.journal_file.end > self.prior_end;
                self.journal_file.poisoned = true;
            }
            return .proceed;
        }
    };
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const engine = try legacy.open(path[0..try tmp.dir.realPath(test_io, &path)], "local");
    defer legacy.close(engine);
    var witness: Witness = .{ .engine = engine };
    const dir = legacy.dir(engine);
    const store = legacy.identity(engine);
    const who: journal.Number = .{ .id = client, .number = 1 };
    const request = text("key") ++ absent ++ one;
    {
        var log = try journal.Journal.open(test_allocator, test_io, dir, store, life);
        defer log.close();
        var state = try recovery.State.open(test_allocator, &log, witness.evidence());
        defer state.deinit();
        try state.enroll(&log, client);
        const before = log.end;
        // A genuinely read-only descriptor refuses the placement write under
        // the current engine lock, before the CAS may execute.
        const writer_fd = log.file;
        const read_only = try dir.openFile(test_io, journal.name, .{ .mode = .read_only });
        defer read_only.close(test_io);
        log.file = read_only;
        defer log.file = writer_fd;
        try testing.expectError(error.OutcomeUnknown, dispatch(test_allocator, engine, &state, &log, who, .cas, &request, .fresh));
        try testing.expect(state.failed);
        try testing.expectEqual(before, log.end);
        try testing.expectEqualDeep(Read{ .value = null }, read(engine, "key"));
    }
    {
        var log = try journal.Journal.open(test_allocator, test_io, dir, store, life);
        defer log.close();
        var state = try recovery.State.open(test_allocator, &log, witness.evidence());
        defer state.deinit();
        var gate: Gate = .{ .journal_file = &log, .prior_end = log.end };
        engine.durable.?.fault = .{ .context = &gate, .callback = Gate.visit };
        defer engine.durable.?.fault = .{};
        try testing.expectError(error.OutcomeUnknown, dispatch(test_allocator, engine, &state, &log, who, .cas, &request, .fresh));
        try testing.expect(gate.saw_placement);
        try testing.expect(state.failed);
        try testing.expectEqual(@as(?journal.Number, who), state.open_swap);
        try testing.expectEqualDeep(Read{ .value = one }, read(engine, "key"));
    }
    {
        var log = try journal.Journal.open(test_allocator, test_io, dir, store, life);
        defer log.close();
        var state = try recovery.State.open(test_allocator, &log, witness.evidence());
        defer state.deinit();
        try testing.expectEqual(recovery.Replay.swap_done, try state.replay(client, 1, @intFromEnum(frame.Operation.cas), &request, witness.evidence()));
        const completed = log.end;
        try execute(&witness, &state, &log, 1, .cas, &request, 0, &(empty ++ absent));
        try testing.expectEqual(completed, log.end);
    }
}
