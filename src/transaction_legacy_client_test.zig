//! Exercise the legacy client on actual private, same-user byte streams.
//! The scripted peer validates every request and closes at a known frame
//! boundary to model losing a reply without clocks or sleeps.
const std = @import("std");
const legacy = @import("server/legacy_client.zig");
const adapter = @import("server/frame_adapter.zig");
const receipts = @import("storage/receipt_log.zig");
const session = @import("server/session.zig");
const listener = @import("server/listener.zig");
const frame = adapter.frame;
const e = std.testing;
const io = e.io;
const a = e.allocator;

const store: [16]u8 = @splat(1);
const id: [16]u8 = @splat(2);
const first_life: [16]u8 = @splat(3);
const next_life: [16]u8 = @splat(4);
const remote_handle = 73;
const empty = le(u32, 0);
const address = [2]u8{ 0x1e, 0x20 } ++ [1]u8{5} ** 32;

fn le(comptime T: type, value: T) [@sizeOf(T)]u8 {
    var bytes: [@sizeOf(T)]u8 = undefined;
    std.mem.writeInt(T, &bytes, value, .little);
    return bytes;
}

fn text(comptime bytes: []const u8) [4 + bytes.len]u8 {
    return le(u32, bytes.len) ++ bytes[0..bytes.len].*;
}

fn sockets() ![2]std.Io.net.Stream {
    var fds: [2]std.posix.fd_t = undefined;
    if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fds) != 0)
        return error.SocketPairFailed;
    return .{
        .{ .socket = .{ .handle = fds[0], .address = .{ .ip4 = .loopback(0) } } },
        .{ .socket = .{ .handle = fds[1], .address = .{ .ip4 = .loopback(0) } } },
    };
}

const Step = struct {
    op: frame.Operation,
    payload: []const u8 = "",
    response: union(enum) {
        reply: []const u8,
        refusal: struct { code: u32, payload: []const u8 },
        drop,
    },
};

const Peer = struct {
    target: listener.Identity,
    expected_resume: bool,
    life: [16]u8 = first_life,
    newest: u64 = 0,
    seen: u64 = 0,
    first_number: u64 = 1,
    hello: enum { accept, taken, no_message } = .accept,
    steps: []const Step = &.{},

    stream: std.Io.net.Stream = undefined,
    failure: ?anyerror = null,

    const Started = struct { socket: std.Io.net.Stream, thread: std.Thread };

    fn start(self: *Peer) !Started {
        const pair = try sockets();
        errdefer pair[0].close(io);
        errdefer pair[1].close(io);
        self.stream = pair[1];
        return .{ .socket = pair[0], .thread = try std.Thread.spawn(.{}, run, .{self}) };
    }

    fn run(self: *Peer) void {
        defer self.stream.close(io);
        self.exchange() catch |err| {
            self.failure = err;
        };
    }

    fn receive(reader: *std.Io.Reader, op: frame.Operation, number: u64) !?adapter.Message {
        const incoming = (try adapter.receive(a, reader, .{
            .kind = .request,
            .order = if (number == 0) .hello else .{ .exact = number },
            .expected_operation = op,
        })) orelse return null;
        return switch (incoming) {
            .message => |value| value,
            .refusal => |failure| failure.reason,
        };
    }

    fn exchange(self: *Peer) !void {
        // The negative probe never writes. Its client can close the socket
        // before this thread runs, so it needs no socket options.
        if (self.hello != .no_message) try listener.authenticate(self.stream);
        var input: [512]u8 = undefined;
        var output: [512]u8 = undefined;
        var reader = self.stream.reader(io, &input);
        var writer = self.stream.writer(io, &output);

        if (try receive(&reader.interface, .hello, 0)) |incoming| {
            var hello = incoming;
            defer hello.deinit();
            if (self.hello == .no_message) return error.UnexpectedTestHello;
            try e.expectEqualDeep(session.Hello{
                .id = id,
                .target = self.target,
                .resume_id = self.expected_resume,
            }, try session.Hello.parse(hello.payload));
        } else {
            if (self.hello == .no_message) return;
            return error.MissingTestHello;
        }
        var meta: frame.Metadata = .{ .kind = .answer, .operation = .hello, .number = 0 };
        if (self.hello == .taken) {
            meta.code = 11;
            try adapter.send(&writer.interface, 512, meta, &text("ClientIdTaken"));
            try writer.interface.flush();
            return;
        }

        const node = "test";
        const welcome = try session.welcome(a, node, store, self.life);
        defer a.free(welcome);
        const floors = welcome[48 + node.len ..];
        @memcpy(floors[0..8], &le(u64, self.newest));
        @memcpy(floors[8..16], &le(u64, self.seen));
        try adapter.send(&writer.interface, 512, meta, welcome);
        try writer.interface.flush();

        for (self.steps, 0..) |step, offset| {
            const number = self.first_number + offset;
            var incoming = (try receive(&reader.interface, step.op, number)) orelse return error.MissingTestRequest;
            defer incoming.deinit();
            try e.expectEqual(number - 1, incoming.metadata.seen);
            try e.expectEqualSlices(u8, step.payload, incoming.payload);
            meta = .{ .kind = .answer, .operation = step.op, .number = number };
            switch (step.response) {
                .drop => return,
                .reply => |payload| try adapter.send(&writer.interface, 512, meta, payload),
                .refusal => |failure| {
                    meta.code = failure.code;
                    try adapter.send(&writer.interface, 512, meta, failure.payload);
                },
            }
            try writer.interface.flush();
        }
    }

    fn finish(self: *Peer, running: *?Started) !void {
        if (running.*) |active| active.thread.join();
        running.* = null;
        if (self.failure) |err| return err;
    }
};

test "transaction legacy client resumes exact lost K bytes and advances only after the answer" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const target = try listener.identity(tmp.dir);
    var client = try legacy.Client.init(a, io, tmp.dir, store, id);
    defer client.deinit();
    const cas = text("head") ++ [1]u8{0} ++ [1]u8{0} ** 34 ++ address;
    const cas_result = [1]u8{0} ** 35;
    var prior: Peer = .{ .target = target, .expected_resume = false, .steps = &.{
        .{ .op = .arena_has, .payload = &address, .response = .{ .refusal = .{
            .code = 7,
            .payload = &text("ServerMemoryFull"),
        } } },
        .{ .op = .cas, .payload = &cas, .response = .drop },
    } };
    var running: ?Peer.Started = try prior.start();
    defer {
        client.disconnect();
        prior.finish(&running) catch {};
    }
    try client.attach(running.?.socket);
    {
        var answer = try client.call(.arena_has, &address);
        defer answer.deinit();
        try e.expectEqual(@as(u32, 7), answer.code());
        try e.expectEqualStrings("ServerMemoryFull", answer.reason());
        try e.expectEqualSlices(u8, "", answer.result());
    }
    var caller_memory = cas;
    try e.expectError(error.ServerGone, client.call(.cas, &caller_memory));
    @memset(&caller_memory, 0x7f);
    try prior.finish(&running);

    var replacement: Peer = .{
        .target = target,
        .expected_resume = true,
        .life = next_life,
        .newest = 2,
        .seen = 1,
        .first_number = 2,
        .steps = &.{
            .{ .op = .cas, .payload = &cas, .response = .{ .reply = &(empty ++ cas_result) } },
            .{ .op = .bye, .response = .{ .reply = &empty } },
        },
    };
    var retrying: ?Peer.Started = try replacement.start();
    defer {
        client.disconnect();
        replacement.finish(&retrying) catch {};
    }
    try client.attach(retrying.?.socket);
    {
        var answer = try client.retry();
        defer answer.deinit();
        try e.expectEqual(@as(u32, 0), answer.code());
        try e.expectEqualStrings("", answer.reason());
        try e.expectEqualSlices(u8, &cas_result, answer.result());
    }
    {
        var goodbye = try client.call(.bye, "");
        defer goodbye.deinit();
        try e.expectEqual(@as(u32, 0), goodbye.code());
    }
    try e.expectError(error.Closed, client.call(.barrier, ""));
    try replacement.finish(&retrying);
}

test "transaction legacy client terminal ClientIdTaken never sends a resume HELLO" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const target = try listener.identity(tmp.dir);
    var client = try legacy.Client.init(a, io, tmp.dir, store, id);
    defer client.deinit();
    var refusing: Peer = .{ .target = target, .expected_resume = false, .hello = .taken };
    var running: ?Peer.Started = try refusing.start();
    defer {
        client.disconnect();
        refusing.finish(&running) catch {};
    }
    try e.expectError(error.ClientIdTaken, client.attach(running.?.socket));
    try refusing.finish(&running);

    var no_hello: Peer = .{ .target = target, .expected_resume = false, .hello = .no_message };
    var second: ?Peer.Started = try no_hello.start();
    defer {
        client.disconnect();
        no_hello.finish(&second) catch {};
    }
    try e.expectError(error.ClientForgotten, client.attach(second.?.socket));
    try no_hello.finish(&second);
}

fn scriptOne(client: *legacy.Client, target: listener.Identity, resume_session: bool, newest: u64, step: Step) !?legacy.Answer {
    var peer: Peer = .{ .target = target, .expected_resume = resume_session, .newest = newest, .steps = &.{step} };
    var running: ?Peer.Started = try peer.start();
    defer {
        client.disconnect();
        peer.finish(&running) catch {};
    }
    try client.attach(running.?.socket);
    var answer: ?legacy.Answer = (if (resume_session) client.retry() else client.call(step.op, step.payload)) catch |err| switch (err) {
        error.ServerGone => null,
        else => return err,
    };
    errdefer if (answer) |*owned| owned.deinit();
    try peer.finish(&running);
    return answer;
}

test "transaction legacy client keeps exact K bytes after mismatched replay results" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const target = try listener.identity(tmp.dir);
    const node = "test";
    const timestamp = "2026-10-24T00:00:00Z";
    const append_request = text(node) ++ text("t") ++ text(timestamp) ++ text("{}");
    const row: receipts.Receipt = .{
        .seq = 1,
        .prev = receipts.genesis,
        .hash = try receipts.v1.chainHash(a, node, 1, receipts.genesis, "t", timestamp, "{}"),
        .kind = "t",
        .at = timestamp,
        .body = "{}",
    };
    var raw: [512]u8 = undefined;
    const size = receipts.encodedLen(row);
    @memcpy(raw[0..8], &(empty ++ le(u32, @intCast(size))));
    receipts.encodeInto(raw[8..][0..size], row);
    const hard = raw[0 .. 8 + size];
    const soft = raw[0 .. 16 + size];
    @memcpy(soft[hard.len..][0..8], &le(u64, row.seq));
    var wrong_sequence: [512]u8 = undefined;
    @memcpy(wrong_sequence[0..soft.len], soft);
    @memcpy(wrong_sequence[hard.len..][0..8], &le(u64, row.seq + 1));
    const absent = [1]u8{0} ** 35;
    const cas_all = [1]u8{1} ++ text("head") ++ absent ++ [1]u8{1} ++ address;

    const cases: []const struct { bad: Step, good: Step } = &.{
        .{
            .bad = .{ .op = .log_append, .payload = &append_request, .response = .{ .reply = &(empty ++ empty) } },
            .good = .{ .op = .log_append, .payload = &append_request, .response = .{ .reply = hard } },
        },
        .{
            .bad = .{ .op = .log_append_soft, .payload = &append_request, .response = .{ .reply = wrong_sequence[0..soft.len] } },
            .good = .{ .op = .log_append_soft, .payload = &append_request, .response = .{ .reply = soft } },
        },
        .{
            .bad = .{ .op = .cas_all, .payload = &cas_all, .response = .{ .refusal = .{ .code = 6, .payload = &(text("CasMismatch") ++ le(u64, 1) ++ absent) } } },
            .good = .{ .op = .cas_all, .payload = &cas_all, .response = .{ .refusal = .{ .code = 6, .payload = &(text("CasMismatch") ++ le(u64, 0) ++ absent) } } },
        },
    };
    for (cases) |case| {
        var client = try legacy.Client.init(a, io, tmp.dir, store, id);
        defer client.deinit();
        var dropped = case.bad;
        dropped.response = .drop;
        try expectLost(try scriptOne(&client, target, false, 0, dropped));
        try expectLost(try scriptOne(&client, target, true, 1, case.bad));
        try e.expectEqual(@as(u64, 0), client.slot.seen);
        const pending = client.slot.unanswered() orelse return error.MissingPendingRequest;
        try e.expectEqual(@as(u64, 1), pending.metadata.number);
        try e.expectEqualSlices(u8, case.bad.payload, pending.payload);

        var answer = (try scriptOne(&client, target, true, 1, case.good)) orelse return error.MissingTestAnswer;
        defer answer.deinit();
        try e.expectEqual(if (case.good.op == .cas_all) @as(u32, 6) else @as(u32, 0), answer.code());
        try e.expectEqual(@as(u64, 1), client.slot.seen);
        try e.expect(client.slot.unanswered() == null);
    }
}

fn expectLost(answer: ?legacy.Answer) !void {
    if (answer) |value| {
        var owned = value;
        owned.deinit();
        return error.UnexpectedTestAnswer;
    }
}

test "transaction legacy client rewrites live handles and refuses earlier handles cursors and waits locally" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const target = try listener.identity(tmp.dir);
    var client = try legacy.Client.init(a, io, tmp.dir, store, id);
    defer client.deinit();

    const opaque_handle = le(u64, remote_handle);
    const scan_request = le(u32, 1) ++ text("") ++ le(u32, 1) ++ le(u64, 0);
    const scan_continue = le(u32, 1) ++ text("next") ++ le(u32, 1) ++ le(u64, remote_handle);
    const scan_final_answer = empty ++ le(u64, remote_handle) ++ text("") ++ [1]u8{0};
    const scan_first_answer = empty ++ le(u64, remote_handle) ++ text("") ++ [1]u8{1};
    const node = "test";
    const timestamp = "2026-10-24T00:00:00Z";
    const soft_request = text(node) ++ text("t") ++ text(timestamp) ++ text("{}");
    const row: receipts.Receipt = .{
        .seq = 1,
        .prev = receipts.genesis,
        .hash = try receipts.v1.chainHash(a, node, 1, receipts.genesis, "t", timestamp, "{}"),
        .kind = "t",
        .at = timestamp,
        .body = "{}",
    };
    var soft_answer: [512]u8 = undefined;
    const receipt_size = receipts.encodedLen(row);
    @memcpy(soft_answer[0..4], &empty);
    @memcpy(soft_answer[4..8], &le(u32, @intCast(receipt_size)));
    receipts.encodeInto(soft_answer[8..][0..receipt_size], row);
    @memcpy(soft_answer[8 + receipt_size ..][0..8], &le(u64, row.seq));
    const wait = text(node) ++ le(u64, row.seq) ++ first_life;
    const before = [_]Step{
        .{ .op = .arena_put_begin, .response = .{ .reply = &(empty ++ opaque_handle) } },
        .{ .op = .arena_put_chunk, .payload = &(opaque_handle ++ text("part")), .response = .{ .reply = &empty } },
        .{ .op = .map_fork, .payload = &address, .response = .{ .reply = &(empty ++ opaque_handle) } },
        .{ .op = .scan, .payload = &scan_request, .response = .{ .reply = &scan_first_answer } },
        .{ .op = .scan, .payload = &scan_continue, .response = .{ .reply = &scan_final_answer } },
        .{ .op = .log_append_soft, .payload = &soft_request, .response = .{ .reply = soft_answer[0 .. 16 + receipt_size] } },
        .{ .op = .log_wait, .payload = &wait, .response = .drop },
    };
    var original: Peer = .{ .target = target, .expected_resume = false, .steps = &before };
    var running: ?Peer.Started = try original.start();
    defer {
        client.disconnect();
        original.finish(&running) catch {};
    }
    try client.attach(running.?.socket);
    const old_stream = try localHandle(&client, .arena_put_begin, "");
    {
        const chunk = le(u64, old_stream) ++ text("part");
        var answer = try client.call(.arena_put_chunk, &chunk);
        defer answer.deinit();
        try e.expectEqual(@as(u32, 0), answer.code());
    }
    const old_fork = try localHandle(&client, .map_fork, &address);
    try e.expect(old_fork > old_stream);
    try e.expect(old_stream != remote_handle);
    const cursor = blk: {
        var answer = try client.call(.scan, &scan_request);
        defer answer.deinit();
        try e.expectEqual(@as(u32, 0), answer.code());
        break :blk answer.cursor orelse return error.MissingTestCursor;
    };
    {
        var page = try client.nextPage(&scan_continue, cursor);
        defer page.deinit();
        try e.expectEqual(@as(u32, 0), page.code());
        try e.expect(page.cursor == null);
    }
    {
        var soft = try client.call(.log_append_soft, &soft_request);
        defer soft.deinit();
        try e.expectEqual(@as(u32, 0), soft.code());
        try e.expectEqualSlices(u8, soft_answer[4 .. 16 + receipt_size], soft.result());
    }
    try e.expectError(error.ServerGone, client.call(.log_wait, &wait));
    try original.finish(&running);

    var replacement: Peer = .{
        .target = target,
        .expected_resume = true,
        .life = next_life,
        .newest = 6,
        .seen = 6,
        .first_number = 7,
        .steps = &.{
            .{ .op = .arena_put_begin, .response = .{ .reply = &(empty ++ opaque_handle) } },
            .{ .op = .arena_put_finish, .payload = &opaque_handle, .response = .{ .reply = &(empty ++ address) } },
        },
    };
    var reconnected: ?Peer.Started = try replacement.start();
    defer {
        client.disconnect();
        replacement.finish(&reconnected) catch {};
    }
    // The WELCOME is sound and opens the new connection. The unanswered
    // wait itself has no authority for a different server life.
    try e.expectError(error.OtherLife, client.attach(reconnected.?.socket));
    try e.expectError(error.UnknownStream, client.call(.arena_put_abort, &le(u64, old_stream)));
    try e.expectError(error.UnknownFork, client.call(.map_drop, &le(u64, old_fork)));
    try e.expectError(error.ScanChanged, client.nextPage(&scan_continue, cursor));
    try e.expectError(error.OtherLife, client.call(.log_wait, &wait));

    const new_stream = try localHandle(&client, .arena_put_begin, "");
    try e.expect(new_stream > old_stream);
    try e.expectError(error.UnknownStream, client.call(.arena_put_abort, &le(u64, old_stream)));
    const ending = le(u64, new_stream);
    var answer = try client.call(.arena_put_finish, &ending);
    defer answer.deinit();
    try e.expectEqual(@as(u32, 0), answer.code());
    try e.expectEqualSlices(u8, &address, answer.result());
    try replacement.finish(&reconnected);
}

fn localHandle(client: *legacy.Client, op: frame.Operation, payload: []const u8) !u64 {
    var answer = try client.call(op, payload);
    defer answer.deinit();
    try e.expectEqual(@as(u32, 0), answer.code());
    return std.mem.readInt(u64, answer.result()[0..8], .little);
}
