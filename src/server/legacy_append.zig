//! RU-05 append groups. The host serializes the writer and journal and
//! supplies live receipt evidence. A failed placement ends admission without
//! an answer. Historical custody is a separate host decision.
const std = @import("std");
const native = @import("../grove_abi.zig").legacy_server;
const engine_api = @import("legacy_engine.zig");
const receipts = @import("../storage/receipt_log.zig");
const frame = @import("../storage/store_frame.zig");
const wire = @import("../storage/store_payload.zig");
const recovery = @import("request_recovery.zig");
const journal = @import("request_journal.zig");
const Allocator = std.mem.Allocator;
const Engine = engine_api.Engine;
const Reply = engine_api.Reply;

pub fn supports(op: frame.Operation) bool {
    return op == .log_append or op == .log_append_soft or op == .log_wait;
}

/// The host has already looked up the exact request digest and classified the
/// replay. It owns client seen/answer bookkeeping and must stop on error.OutcomeUnknown.
pub fn dispatch(a: Allocator, engine: *Engine, state: *recovery.State, log: *journal.Journal, who: journal.Number, life: journal.Id, op: frame.Operation, payload: []const u8, replay: recovery.Replay, evidence: recovery.Evidence) !Reply {
    if (state.failed) return error.OutcomeUnknown;

    if (!supports(op)) return refused(a, 8, "UnknownOperation");
    wire.validate(.{ .kind = .request, .operation = op, .number = 1 }, payload) catch |err| switch (err) {
        error.RequestTooLarge => return refused(a, 7, "RequestTooLarge"),
        else => return refused(a, 3, "Malformed"),
    };
    var r = wire.Reader.init(payload);
    const node = try r.bytes();
    if (replay == .in_doubt) return refused(a, 12, "RequestInDoubt");
    if (op == .log_wait) {
        if (replay != .fresh) return fence(state);
        const seq = try r.int(u64);
        if (!std.mem.eql(u8, &life, try r.id())) return refused(a, 12, "OtherLife");
        const out = try success(a, 0);
        errdefer out.deinit(a);
        const rc = native.logWait(engine, node.ptr, node.len, seq);
        if (rc == 12) return fence(state);
        if (rc != 0) {
            const failure = try abiRefusal(a, engine, rc);
            out.deinit(a);
            return failure;
        }
        return out;
    }

    const kind = try r.bytes();
    const at = try r.bytes();
    const body = try r.bytes();
    switch (replay) {
        .row_receipt => |raw| {
            const saved = decodeReceipt(node, raw) catch return fence(state);
            if (!std.mem.eql(u8, saved.kind, kind) or !std.mem.eql(u8, saved.at, at) or !std.mem.eql(u8, saved.body, body)) return fence(state);
            const out = try receiptReply(a, op, raw.len, saved.seq);
            @memcpy(out.payload[8..][0..raw.len], raw);
            return out;
        },
        .fresh, .retry => {},
        .in_doubt => unreachable,
        .waiting, .swap_done => return fence(state),
    }

    const predicted = native.planAppend(a, engine, node, kind, at, body) catch |err| {
        const status = native.status(err);
        if (status == 12) return fence(state);
        return refused(a, status, @errorName(err));
    };
    var answer: ?Reply = null;
    errdefer if (answer) |owned| owned.deinit(a);
    const prepared = try prepare(a, who, op, payload, node, predicted, &answer);
    try publish(engine, state, log, &.{prepared}, evidence, null);
    return answer.?;
}

const max_group_requests = 128;
const max_group_bytes = 2 << 20;

pub const Request = struct {
    who: journal.Number,
    op: frame.Operation,
    payload: []const u8,
    answer: ?Reply = null,
};

const Prepared = struct {
    row: journal.Row,
    receipt: receipts.Receipt,
    encoded: []const u8,
};

/// The host may let readers enter while the subgroup's native waits run.
/// Keep the writer turn and resources alive. End must restore exclusivity
/// before returning, even when the native wait failed.
pub const ReadWindow = struct {
    context: *anyopaque,
    begin: *const fn (*anyopaque) void,
    end: *const fn (*anyopaque, bool) bool,
};

/// Fresh append requests from distinct clients, in writer-turn order. Each
/// assigned answer is caller-owned even if a later request or barrier fails.
/// The caller must not send any of these answers if dispatch returns an error.
pub fn dispatchGroup(a: Allocator, engine: *Engine, state: *recovery.State, log: *journal.Journal, requests: []Request, evidence: recovery.Evidence) !void {
    return dispatchWindow(a, engine, state, log, requests, evidence, null);
}

/// Same fresh-group contract as dispatchGroup, with a window per subgroup.
pub fn dispatchWindow(a: Allocator, engine: *Engine, state: *recovery.State, log: *journal.Journal, requests: []Request, evidence: recovery.Evidence, window: ?ReadWindow) !void {
    if (state.failed) return error.OutcomeUnknown;
    if (requests.len == 0 or requests.len > max_group_requests) return error.GroupTooLarge;
    for (requests, 0..) |request, i| {
        if (request.answer != null or request.who.number == 0 or
            (request.op != .log_append and request.op != .log_append_soft))
            return error.Malformed;
        for (requests[0..i]) |earlier| {
            if (std.meta.eql(request.who.id, earlier.who.id)) return error.Malformed;
        }
    }

    var staged: [max_group_requests]Prepared = undefined;
    var count: usize = 0;
    var bytes: usize = 0;
    var published = false;
    errdefer if (published) {
        state.failed = true;
    };
    for (requests) |*request| {
        wire.validate(.{ .kind = .request, .operation = request.op, .number = request.who.number }, request.payload) catch |err| {
            request.answer = switch (err) {
                error.RequestTooLarge => try refused(a, 7, "RequestTooLarge"),
                else => try refused(a, 3, "Malformed"),
            };
            continue;
        };
        var r = wire.Reader.init(request.payload);
        const node = try r.bytes();
        const kind = try r.bytes();
        const at = try r.bytes();
        const body = try r.bytes();
        const predicted = native.planNext(a, engine, node, kind, at, body, previous(staged[0..count], node)) catch |err| {
            const status = native.status(err);
            if (status == 12) return fence(state);
            request.answer = try refused(a, status, @errorName(err));
            continue;
        };
        const size = receipts.encodedLen(predicted);
        if (size > max_group_bytes) {
            request.answer = try refused(a, 7, "GroupTooLarge");
            continue;
        }
        if (size > max_group_bytes - bytes) {
            try publish(engine, state, log, staged[0..count], evidence, window);
            published = true;
            count = 0;
            bytes = 0;
            // A prediction that depended on this subgroup now has its exact
            // predecessor committed. The next placement still checks the tip.
        }
        staged[count] = try prepare(a, request.who, request.op, request.payload, node, predicted, &request.answer);
        count += 1;
        bytes += size;
    }
    if (count != 0) try publish(engine, state, log, staged[0..count], evidence, window);
}

fn previous(rows: []const Prepared, node: []const u8) ?receipts.Receipt {
    var i = rows.len;
    while (i != 0) {
        i -= 1;
        if (std.mem.eql(u8, rows[i].row.node, node)) return rows[i].receipt;
    }
    return null;
}

fn prepare(a: Allocator, who: journal.Number, op: frame.Operation, payload: []const u8, node: []const u8, predicted: receipts.Receipt, answer: *?Reply) !Prepared {
    const len = receipts.encodedLen(predicted);
    const out = try receiptReply(a, op, len, predicted.seq);
    const encoded = out.payload[8..][0..len];
    receipts.encodeInto(encoded, predicted);
    answer.* = out;
    return .{
        .row = .{
            .id = who.id,
            .number = who.number,
            .node = node,
            .sequence = predicted.seq,
            .hash = predicted.hash,
            .digest = journal.requestDigest(@intFromEnum(op), payload),
        },
        .receipt = predicted,
        .encoded = encoded,
    };
}

fn publish(engine: *Engine, state: *recovery.State, log: *journal.Journal, rows: []const Prepared, evidence: recovery.Evidence, window: ?ReadWindow) !void {
    std.debug.assert(rows.len != 0 and rows.len <= max_group_requests);
    var lines: [max_group_requests]journal.Line = undefined;
    for (rows, lines[0..rows.len]) |row, *line| line.* = .{ .row = row.row };
    // One sync covers every placement before any native append can publish.
    state.placeRows(log, lines[0..rows.len]) catch return fence(state);

    for (rows) |row| {
        const node = row.row.node;
        const r = row.receipt;
        var engine_receipt: native.Buffer = .{};
        defer native.freeBuffer(engine_receipt);
        var sequence: u64 = 0;
        if (native.appendSoft(engine, node.ptr, node.len, r.kind.ptr, r.kind.len, r.at.ptr, r.at.len, r.body.ptr, r.body.len, &engine_receipt, &sequence) != 0)
            return fence(state);
        if (sequence != r.seq or !std.mem.eql(u8, row.encoded, bufferBytes(engine_receipt)))
            return fence(state);
    }

    // Determine all waits while still exclusive. Inside the window only the
    // native wait and its local status are used. In particular, another reader
    // may replace the engine's last error before the actor lock is restored.
    var waits = std.StaticBitSet(max_group_requests).initEmpty();
    for (rows, 0..) |row, i| {
        if (previous(rows[i + 1 ..], row.row.node) == null) waits.set(i);
    }
    var pending = waits.iterator(.{});
    var waited = true;
    if (window) |w| w.begin(w.context);
    while (pending.next()) |i| {
        const row = rows[i].row;
        if (native.logWait(engine, row.node.ptr, row.node.len, row.sequence) != 0) {
            waited = false;
            break;
        }
    }
    const accepted = if (window) |w| w.end(w.context, waited) else true;
    if (!waited or !accepted) return fence(state);

    var witness: Live = .{ .host = evidence, .rows = rows };
    state.confirmRows(.{ .context = &witness, .receipt = Live.confirm, .swapValues = Live.unexpectedSwap }) catch return fence(state);
    if (witness.confirmed != rows.len) return fence(state);
}

const Live = struct {
    host: recovery.Evidence,
    rows: []const Prepared,
    seen: std.StaticBitSet(max_group_requests) = .initEmpty(),
    confirmed: usize = 0,

    fn confirm(ctx: *anyopaque, row: journal.Row) anyerror!recovery.RowEvidence {
        const self: *Live = @ptrCast(@alignCast(ctx));
        for (self.rows, 0..) |expected, i| {
            if (!std.meta.eql(expected.row.id, row.id) or expected.row.number != row.number) continue;
            if (self.seen.isSet(i) or expected.row.sequence != row.sequence or
                !std.meta.eql(expected.row.hash, row.hash) or !std.meta.eql(expected.row.digest, row.digest) or
                !std.mem.eql(u8, expected.row.node, row.node)) return error.PlaceDiffers;
            const visible = try self.host.receipt(self.host.context, row);
            const got = visible.receipt orelse return error.PlaceDiffers;
            if (!std.mem.eql(u8, got.bytes, expected.encoded)) return error.PlaceDiffers;
            self.seen.set(i);
            self.confirmed += 1;
            return visible;
        }
        return error.PlaceDiffers;
    }

    fn unexpectedSwap(_: *anyopaque, _: journal.SwapBegins, _: []?journal.Hash) anyerror!recovery.Custody {
        return error.PlaceDiffers;
    }
};

fn fence(state: *recovery.State) error{OutcomeUnknown} {
    state.failed = true;
    return error.OutcomeUnknown;
}

/// Read the exact committed row using Format-2's verified index and frames.
/// Independently check the re-encoded receipt's chain hash and the placed hash.
/// An absent position returns null. A conflicting row or corrupt chain fails
/// closed. Equality of row bytes alone grants no historical custody.
pub fn receipt(a: Allocator, engine: *Engine, row: journal.Row) !?[]u8 {
    if (row.sequence == 0) return error.Corrupt;
    var out: native.Buffer = .{};
    defer native.freeBuffer(out);
    const rc = native.logRead(engine, row.node.ptr, row.node.len, row.sequence, 1, &out);
    switch (rc) {
        0 => {},
        7 => return error.ReceiptUnavailable,
        10 => return error.Corrupt,
        12 => return error.OutcomeUnknown,
        else => return error.ReceiptUnavailable,
    }
    const raw = bufferBytes(out);
    if (raw.len == 0) return null;
    const decoded = try decodeReceipt(row.node, raw);
    if (decoded.seq != row.sequence or !std.mem.eql(u8, &decoded.hash, &row.hash)) return error.ReceiptMismatch;
    return try a.dupe(u8, raw);
}

fn decodeReceipt(node: []const u8, raw: []const u8) !receipts.Receipt {
    const decoded = receipts.decode(raw) catch return error.Corrupt;
    const r = decoded.receipt;
    if (decoded.consumed != raw.len or r.seq == 0 or !receipts.v1.verifyNext(node, r.seq - 1, r.prev, r)) return error.Corrupt;
    return r;
}

fn bufferBytes(raw: native.Buffer) []const u8 {
    return if (raw.ptr) |ptr| ptr[0..raw.len] else &.{};
}

fn receiptReply(a: Allocator, op: frame.Operation, length: usize, sequence: u64) !Reply {
    if (length > 3 << 20) return error.Corrupt;
    const soft = op == .log_append_soft;
    const out = try success(a, 4 + length + @as(usize, if (soft) 8 else 0));
    std.mem.writeInt(u32, out.payload[4..8], @intCast(length), .little);
    if (soft) std.mem.writeInt(u64, out.payload[8 + length ..][0..8], sequence, .little);
    return out;
}

fn success(a: Allocator, fields: usize) !Reply {
    const bytes = try a.alloc(u8, 4 + fields);
    @memset(bytes[0..4], 0);
    return .{ .code = 0, .payload = bytes };
}

fn refused(a: Allocator, code: u32, text: []const u8) !Reply {
    const bytes = try a.alloc(u8, 4 + text.len);
    std.mem.writeInt(u32, bytes[0..4], @intCast(text.len), .little);
    @memcpy(bytes[4..], text);
    return .{ .code = code, .payload = bytes };
}

fn abiRefusal(a: Allocator, engine: *Engine, rc: i32) !Reply {
    var text: [wire.max_error_text]u8 = undefined;
    const len = native.lastError(engine, &text, text.len);
    return refused(a, @intCast(rc), text[0..@min(len, text.len)]);
}

const testing = std.testing;
const ta = testing.allocator;
const life_id: journal.Id = @splat(1);
const caller: journal.Id = @splat(2);
const first: journal.Number = .{ .id = caller, .number = 1 };
const example_request = "\x05\x00\x00\x00local\x01\x00\x00\x00t\x14\x00\x00\x002026-12-25T00:00:00Z\x02\x00\x00\x00{}";
const at_time = "2026-12-25T00:00:00Z";

const TestEvidence = struct {
    engine: *Engine,
    raw: ?[]u8 = null,
    last: ?journal.Row = null,
    mismatch: bool = false,
    mismatch_at: ?u64 = null,
    examined: usize = 0,
    tips_checked: usize = 0,
    custody: recovery.Custody = .continuous,

    fn deinit(self: *TestEvidence) void {
        if (self.raw) |bytes| ta.free(bytes);
        self.raw = null;
    }

    fn get(self: *TestEvidence) recovery.Evidence {
        return .{ .context = self, .receipt = check, .swapValues = Live.unexpectedSwap };
    }

    fn tip(self: *TestEvidence) recovery.State.Tip {
        return .{ .context = self, .check = checkTip };
    }

    fn checkTip(ctx: *anyopaque, row: journal.Row) anyerror!void {
        const self: *TestEvidence = @ptrCast(@alignCast(ctx));
        self.tips_checked += 1;
        var durable: u64 = 0;
        try testing.expectEqual(0, native.logDurable(self.engine, row.node.ptr, row.node.len, &durable));
        try testing.expectEqual(durable + 1, row.sequence);
    }

    fn check(ctx: *anyopaque, row: journal.Row) anyerror!recovery.RowEvidence {
        const self: *TestEvidence = @ptrCast(@alignCast(ctx));
        self.deinit();
        self.last = row;
        self.examined += 1;
        self.raw = try receipt(ta, self.engine, row);
        if (self.raw) |raw| {
            if (self.mismatch or self.mismatch_at == row.sequence) raw[raw.len - 1] ^= 1;
            return .{ .custody = self.custody, .receipt = .{ .hash = row.hash, .bytes = raw } };
        }
        return .{ .custody = self.custody };
    }
};

const TestWindow = struct {
    evidence: *TestEvidence,
    state: *recovery.State,
    opened: bool = false,
    begins: usize = 0,
    ends: usize = 0,
    examined: usize = 0,
    last_success: ?bool = null,
    accept: bool = true,

    fn get(self: *TestWindow) ReadWindow {
        return .{ .context = self, .begin = begin, .end = end };
    }

    fn begin(ctx: *anyopaque) void {
        const self: *TestWindow = @ptrCast(@alignCast(ctx));
        std.debug.assert(!self.opened and self.begins == self.ends and !self.state.failed);
        self.examined = self.evidence.examined;
        self.opened = true;
        self.begins += 1;
    }

    fn end(ctx: *anyopaque, success_: bool) bool {
        const self: *TestWindow = @ptrCast(@alignCast(ctx));
        std.debug.assert(self.opened and !self.state.failed);
        std.debug.assert(self.examined == self.evidence.examined);
        self.opened = false;
        self.ends += 1;
        self.last_success = success_;
        return self.accept;
    }

    fn expectPaired(self: TestWindow, count: usize, success_: bool) !void {
        try testing.expect(!self.opened);
        try testing.expectEqual(count, self.begins);
        try testing.expectEqual(count, self.ends);
        try testing.expectEqual(@as(?bool, success_), self.last_success);
    }
};

fn assertAnswer(result: Reply, op: frame.Operation, status: u32) !void {
    try testing.expectEqual(status, result.code);
    try wire.validate(.{ .kind = .answer, .operation = op, .number = 1, .code = result.code }, result.payload);
}

fn testOpen(dir: std.Io.Dir) !*Engine {
    var path: [4096]u8 = undefined;
    return engine_api.open(path[0..try dir.realPath(testing.io, &path)], "local");
}

fn expectDurable(engine: *Engine, seq: u64) !void {
    var mark: u64 = 0;
    try testing.expectEqual(0, native.logDurable(engine, "local", 5, &mark));
    try testing.expectEqual(seq, mark);
}

test "transaction legacy append waits for the mark, replays exact bytes and checks life" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const engine = try testOpen(tmp.dir);
    defer engine_api.close(engine);
    var log = try journal.Journal.open(ta, testing.io, tmp.dir, engine_api.identity(engine), life_id);
    defer log.close();
    var fixture: TestEvidence = .{ .engine = engine };
    defer fixture.deinit();
    var state = try recovery.State.open(ta, &log, fixture.get());
    defer state.deinit();
    try state.enroll(&log, caller);
    const out = try dispatch(ta, engine, &state, &log, first, life_id, .log_append_soft, example_request, .fresh, fixture.get());
    defer out.deinit(ta);
    try assertAnswer(out, .log_append_soft, 0);
    var reader = wire.Reader.init(out.payload);
    try testing.expectEqualStrings("", try reader.bytes());
    const original = try reader.bytes();
    try testing.expectEqual(1, try reader.int(u64));
    try reader.finish();
    try expectDurable(engine, 1);
    const placed = fixture.last.?;
    const on_disk = (try receipt(ta, engine, placed)).?;
    defer ta.free(on_disk);
    try testing.expectEqualSlices(u8, original, on_disk);
    var wrong = placed;
    wrong.hash[2] ^= 1;
    try testing.expectError(error.ReceiptMismatch, receipt(ta, engine, wrong));
    wrong.sequence += 1;
    try testing.expect((try receipt(ta, engine, wrong)) == null);
    try state.observeAnswer(caller, 1);
    const operation = @intFromEnum(frame.Operation.log_append_soft);
    try testing.expectError(error.RequestReused, state.replay(caller, 1, operation, "different", fixture.get()));
    const prior = try state.replay(caller, 1, operation, example_request, fixture.get());
    const replayed = try dispatch(ta, engine, &state, &log, first, life_id, .log_append_soft, example_request, prior, fixture.get());
    defer replayed.deinit(ta);
    try testing.expectEqualSlices(u8, out.payload, replayed.payload);
    try expectDurable(engine, 1);

    const second: journal.Number = .{ .id = caller, .number = 2 };
    const wait_prefix = "\x05\x00\x00\x00local\x01\x00\x00\x00\x00\x00\x00\x00".*;
    const denied = try dispatch(ta, engine, &state, &log, second, life_id, .log_wait, &(wait_prefix ++ caller), .fresh, fixture.get());
    defer denied.deinit(ta);
    try assertAnswer(denied, .log_wait, 12);
    try testing.expectEqualSlices(u8, "\x09\x00\x00\x00OtherLife", denied.payload);
    const waited = try dispatch(ta, engine, &state, &log, second, life_id, .log_wait, &(wait_prefix ++ life_id), .fresh, fixture.get());
    defer waited.deinit(ta);
    try assertAnswer(waited, .log_wait, 0);
    try testing.expectEqualSlices(u8, "\x00\x00\x00\x00", waited.payload);
    try testing.expect(!state.failed);
}

test "transaction legacy append preflight leaves rejected bodies and follower writes outside the journal" {
    const direct = @import("../grove_abi.zig").test_api;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const engine = try testOpen(tmp.dir);
    defer engine_api.close(engine);
    var log = try journal.Journal.open(ta, testing.io, tmp.dir, engine_api.identity(engine), life_id);
    defer log.close();
    var fixture: TestEvidence = .{ .engine = engine };
    defer fixture.deinit();
    var state = try recovery.State.open(ta, &log, fixture.get());
    defer state.deinit();
    try state.enroll(&log, caller);
    const end = log.end;
    var invalid = example_request.*;
    invalid[invalid.len - 1] = '!';
    const bad_body = try dispatch(ta, engine, &state, &log, first, life_id, .log_append, &invalid, .fresh, fixture.get());
    defer bad_body.deinit(ta);
    try assertAnswer(bad_body, .log_append, 3);
    try testing.expectEqualSlices(u8, "\x0d\x00\x00\x00InvalidRecord", bad_body.payload);
    try testing.expectEqual(end, log.end);
    invalid = example_request.*;
    invalid[13] = '#';
    const bad_kind = try dispatch(ta, engine, &state, &log, first, life_id, .log_append, &invalid, .fresh, fixture.get());
    defer bad_kind.deinit(ta);
    try assertAnswer(bad_kind, .log_append, 3);
    try testing.expectEqualSlices(u8, bad_body.payload, bad_kind.payload);
    try testing.expectEqual(end, log.end);

    const row: receipts.Receipt = .{ .seq = 1, .prev = receipts.genesis, .hash = try receipts.v1.chainHash(ta, "other", 1, receipts.genesis, "t", at_time, "{}"), .kind = "t", .at = at_time, .body = "{}" };
    const encoded = try receipts.encode(ta, row);
    defer ta.free(encoded);
    var mark: u64 = 0;
    try testing.expectEqual(0, direct.import(engine, "other", 5, encoded.ptr, encoded.len, &mark));
    try testing.expectEqual(1, mark);
    const follower = example_request[0..4].* ++ "other".* ++ example_request[9..].*;
    const denied = try dispatch(ta, engine, &state, &log, first, life_id, .log_append, &follower, .fresh, fixture.get());
    defer denied.deinit(ta);
    try assertAnswer(denied, .log_append, 11);
    try testing.expectEqualSlices(u8, "\x0c\x00\x00\x00FollowerNode", denied.payload);
    try testing.expectEqual(end, log.end);
    try testing.expect(!state.failed);
}

test "transaction legacy append fences after the committed receipt evidence disagrees" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const engine = try testOpen(tmp.dir);
    defer engine_api.close(engine);
    var log = try journal.Journal.open(ta, testing.io, tmp.dir, engine_api.identity(engine), life_id);
    defer log.close();
    var fixture: TestEvidence = .{ .engine = engine, .mismatch = true };
    defer fixture.deinit();
    var state = try recovery.State.open(ta, &log, fixture.get());
    defer state.deinit();
    try state.enroll(&log, caller);
    try testing.expectError(error.OutcomeUnknown, dispatch(ta, engine, &state, &log, first, life_id, .log_append, example_request, .fresh, fixture.get()));
    try testing.expect(state.failed);
    try testing.expectError(error.OutcomeUnknown, dispatch(ta, engine, &state, &log, first, life_id, .log_append, example_request, .fresh, fixture.get()));
    try expectDurable(engine, 1);

    // Without independent custody, a reopened journal cannot assign a matching
    // committed row to this client. With custody, the durable row is replayed.
    var unknown = try recovery.State.load(ta, &log);
    defer unknown.deinit();
    fixture.custody = .unknown;
    fixture.mismatch = false;
    const actions = try unknown.planRecovery(fixture.get());
    defer ta.free(actions);
    try testing.expectEqual(1, actions.len);
    try testing.expectEqual(.in_doubt, actions[0].resolution);
    fixture.custody = .continuous;
    try unknown.recover(&log, fixture.get());
    const prior = try unknown.replay(caller, 1, @intFromEnum(frame.Operation.log_append), example_request, fixture.get());
    const replayed = try dispatch(ta, engine, &unknown, &log, first, life_id, .log_append, example_request, prior, fixture.get());
    defer replayed.deinit(ta);
    try assertAnswer(replayed, .log_append, 0);
    try expectDurable(engine, 1);
}

fn appendPayload(a: Allocator, body: []const u8) ![]u8 {
    // Drop the example's four-byte body length and its two-byte body.
    const prefix = example_request[0 .. example_request.len - 6];
    const out = try a.alloc(u8, prefix.len + 4 + body.len);
    @memcpy(out[0..prefix.len], prefix);
    std.mem.writeInt(u32, out[prefix.len..][0..4], @intCast(body.len), .little);
    @memcpy(out[prefix.len + 4 ..], body);
    return out;
}

fn groupAnswers(requests: []Request) void {
    for (requests) |row| if (row.answer) |answer| answer.deinit(ta);
}

fn groupedReceipt(grouped: Request, seq: u64) !receipts.Receipt {
    const answer = grouped.answer orelse return error.MissingTestAnswer;
    try assertAnswer(answer, grouped.op, 0);
    var reader = wire.Reader.init(answer.payload);
    try testing.expectEqualStrings("", try reader.bytes());
    const row = try decodeReceipt("local", try reader.bytes());
    try testing.expectEqual(seq, row.seq);
    if (grouped.op == .log_append_soft) try testing.expectEqual(seq, try reader.int(u64));
    try reader.finish();
    return row;
}

test "transaction legacy append group preserves queue order and checks every receipt" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const engine = try testOpen(tmp.dir);
    defer engine_api.close(engine);
    var log = try journal.Journal.open(ta, testing.io, tmp.dir, engine_api.identity(engine), life_id);
    defer log.close();
    var fixture: TestEvidence = .{ .engine = engine };
    defer fixture.deinit();
    var state = try recovery.State.openWriter(ta, &log, fixture.get(), fixture.tip());
    defer state.deinit();

    const second = try appendPayload(ta, "{\"x\":2}");
    defer ta.free(second);
    const third = try appendPayload(ta, "{\"x\":3}");
    defer ta.free(third);
    const invalid = try appendPayload(ta, "{\"x\": 4}");
    defer ta.free(invalid);
    var group = [_]Request{
        .{ .who = .{ .id = @splat(1), .number = 1 }, .op = .log_append, .payload = example_request },
        .{ .who = .{ .id = @splat(2), .number = 1 }, .op = .log_append, .payload = invalid },
        .{ .who = .{ .id = @splat(3), .number = 1 }, .op = .log_append_soft, .payload = second },
        .{ .who = .{ .id = @splat(4), .number = 1 }, .op = .log_append, .payload = third },
    };
    defer groupAnswers(&group);
    for (group) |row| try state.enroll(&log, row.who.id);

    const groups = engine.durable.?.group_commits;
    var window: TestWindow = .{ .evidence = &fixture, .state = &state };
    try dispatchWindow(ta, engine, &state, &log, &group, fixture.get(), window.get());
    try window.expectPaired(1, true);
    try testing.expectEqual(groups + 1, engine.durable.?.group_commits);
    try testing.expectEqual(@as(usize, 3), fixture.examined);
    try testing.expectEqual(@as(usize, 1), fixture.tips_checked);
    try expectDurable(engine, 3);
    const one = try groupedReceipt(group[0], 1);
    const two = try groupedReceipt(group[2], 2);
    const three = try groupedReceipt(group[3], 3);
    try testing.expectEqual(one.hash, two.prev);
    try testing.expectEqual(two.hash, three.prev);
    try testing.expectEqualStrings("{\"x\":2}", two.body);
    try testing.expectEqualStrings("{\"x\":3}", three.body);
    try assertAnswer(group[1].answer.?, .log_append, 3);
    try testing.expectEqualDeep(recovery.Replay.fresh, try state.replay(group[1].who.id, 1, @intFromEnum(frame.Operation.log_append), invalid, fixture.get()));
    var refused_group = [_]Request{.{
        .who = group[1].who,
        .op = .log_append,
        .payload = "malformed",
    }};
    defer groupAnswers(&refused_group);
    try dispatchWindow(ta, engine, &state, &log, &refused_group, fixture.get(), window.get());
    try assertAnswer(refused_group[0].answer.?, .log_append, 3);
    try window.expectPaired(1, true);
}

test "transaction legacy append group splits at two MiB of encoded receipts" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const engine = try testOpen(tmp.dir);
    defer engine_api.close(engine);
    var log = try journal.Journal.open(ta, testing.io, tmp.dir, engine_api.identity(engine), life_id);
    defer log.close();
    var fixture: TestEvidence = .{ .engine = engine };
    defer fixture.deinit();
    var state = try recovery.State.openWriter(ta, &log, fixture.get(), fixture.tip());
    defer state.deinit();

    const body = "{\"x\":\"" ++ "a" ** (16_384 - 8) ++ "\"}";
    const wire_request = try appendPayload(ta, body);
    defer ta.free(wire_request);
    var group: [max_group_requests]Request = undefined;
    for (&group, 1..) |*row, i| row.* = .{
        .who = .{ .id = @splat(@intCast(i)), .number = 1 },
        .op = .log_append,
        .payload = wire_request,
    };
    defer groupAnswers(&group);
    for (group) |row| try state.enroll(&log, row.who.id);
    const groups = engine.durable.?.group_commits;
    var window: TestWindow = .{ .evidence = &fixture, .state = &state };
    try dispatchWindow(ta, engine, &state, &log, &group, fixture.get(), window.get());
    try window.expectPaired(2, true);
    try testing.expectEqual(groups + 2, engine.durable.?.group_commits);
    try testing.expectEqual(group.len, fixture.examined);
    try testing.expectEqual(@as(usize, 2), fixture.tips_checked);
    try expectDurable(engine, group.len);
    var prev = receipts.genesis;
    for (group, 1..) |row, i| {
        const saved = try groupedReceipt(row, i);
        try testing.expectEqual(prev, saved.prev);
        prev = saved.hash;
    }
}

test "transaction legacy append group retains owned answers when a middle committed receipt fails evidence" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const engine = try testOpen(tmp.dir);
    defer engine_api.close(engine);
    var log = try journal.Journal.open(ta, testing.io, tmp.dir, engine_api.identity(engine), life_id);
    defer log.close();
    var fixture: TestEvidence = .{ .engine = engine, .mismatch_at = 2 };
    defer fixture.deinit();
    var state = try recovery.State.openWriter(ta, &log, fixture.get(), fixture.tip());
    defer state.deinit();
    var group = [_]Request{
        .{ .who = .{ .id = @splat(1), .number = 1 }, .op = .log_append, .payload = example_request },
        .{ .who = .{ .id = @splat(2), .number = 1 }, .op = .log_append, .payload = example_request },
        .{ .who = .{ .id = @splat(3), .number = 1 }, .op = .log_append_soft, .payload = example_request },
    };
    defer groupAnswers(&group);
    for (group) |row| try state.enroll(&log, row.who.id);
    try testing.expectError(error.OutcomeUnknown, dispatchGroup(ta, engine, &state, &log, &group, fixture.get()));
    try testing.expect(state.failed);
    try expectDurable(engine, 3);
    for (group, 1..) |row, seq| _ = try groupedReceipt(row, seq);
}

test "transaction legacy append read window ends before fencing on wait failure or host refusal" {
    const fault = @import("../storage/grove_fault_io.zig");
    const WaitFailure = struct {
        fn visit(_: *const anyopaque, point: fault.Point, _: u64) fault.Action {
            return if (point == .file_sync) .sync_failure else .proceed;
        }
    };
    for ([_]bool{ false, true }) |fail_native| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        const engine = try testOpen(tmp.dir);
        defer engine_api.close(engine);
        var log = try journal.Journal.open(ta, testing.io, tmp.dir, engine_api.identity(engine), life_id);
        defer log.close();
        var fixture: TestEvidence = .{ .engine = engine };
        defer fixture.deinit();
        var state = try recovery.State.openWriter(ta, &log, fixture.get(), fixture.tip());
        defer state.deinit();
        var group = [_]Request{.{ .who = first, .op = .log_append, .payload = example_request }};
        defer groupAnswers(&group);
        try state.enroll(&log, first.id);

        var window: TestWindow = .{ .evidence = &fixture, .state = &state, .accept = fail_native };
        if (fail_native) engine.durable.?.fault = .{ .context = &window, .callback = WaitFailure.visit };
        defer engine.durable.?.fault = .{};
        try testing.expectError(error.OutcomeUnknown, dispatchWindow(ta, engine, &state, &log, &group, fixture.get(), window.get()));
        try window.expectPaired(1, !fail_native);
        try testing.expect(state.failed);
        try testing.expectEqual(@as(usize, 0), fixture.examined);
        if (!fail_native) try expectDurable(engine, 1);
    }
}
