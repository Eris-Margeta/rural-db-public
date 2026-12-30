const std = @import("std");
const client = @import("server/client.zig");
const adapter = @import("server/frame_adapter.zig");
const frame = adapter.frame;
const session = @import("server/session.zig");
const listener = @import("server/listener.zig");
const outcome = @import("storage/transaction_outcome.zig");
const wire = @import("storage/transaction_wire.zig");
const t = client.types;
const e = std.testing;
const io = e.io;
const a = e.allocator;

const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const id: t.Id = @splat(4);
const life: t.Id = @splat(5);
const target: listener.Identity = .{ .device = 14, .inode = 23 };
const watch_op: frame.Operation = @enumFromInt(@intFromEnum(t.Operation.watch));
const describe_op: frame.Operation = @enumFromInt(@intFromEnum(t.Operation.describe));
const watch_answer = "RTP1\x01\x00\x04\x01\x01\x02\x00\x00\x00\x00\x00\x00\x00";

fn sockets() ![2]std.Io.net.Stream {
    var fd: [2]std.posix.fd_t = undefined;
    if (std.c.socketpair(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0, &fd) != 0)
        return error.SocketPairFailed;
    return .{
        .{ .socket = .{ .handle = fd[0], .address = .{ .ip4 = .loopback(0) } } },
        .{ .socket = .{ .handle = fd[1], .address = .{ .ip4 = .loopback(0) } } },
    };
}

fn takeRequest(reader: *std.Io.Reader, op: frame.Operation, number: u64) !adapter.Message {
    const incoming = (try adapter.receive(a, reader, .{
        .kind = .request,
        .mode = if (number == 0) .rural1 else .transaction_v1,
        .order = if (number == 0) .hello else .{ .exact = number },
        .expected_operation = op,
    })) orelse return error.MissingTestRequest;
    return switch (incoming) {
        .message => |value| value,
        .refusal => |failure| failure.reason,
    };
}

fn describe(writer: *std.Io.Writer, feature: []const u8, extra: []const []const u8) !void {
    var bytes: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&bytes);
    try w.writeAll("RTP1\x01\x00\x00\x01");
    try w.writeAll(&scope.store_id);
    try w.writeAll(&scope.tenant_id);
    try w.writeAll(&scope.domain_id);
    try w.writeAll(&life);
    for ([_]u64{ 1, 0, 64, 0 }) |v| try w.writeInt(u64, v, .little);
    try w.writeInt(u16, 1, .little);
    try w.writeInt(u32, t.max_request, .little);
    try w.writeInt(u32, t.max_credit, .little);
    for ([_]u16{ t.max_keys, t.max_facts, t.max_pins, t.max_allocations }) |v| try w.writeInt(u16, v, .little);
    try w.writeByte(1);
    try w.writeInt(u32, @intCast(1 + extra.len), .little);
    try w.writeInt(u32, @intCast(feature.len), .little);
    try w.writeAll(feature);
    for (extra) |entry| {
        try w.writeInt(u32, @intCast(entry.len), .little);
        try w.writeAll(entry);
    }
    try adapter.sendTransactionAnswer(writer, .{ .mode = .transaction_v1 }, .{
        .kind = .answer,
        .operation = describe_op,
        .number = 1,
    }, .{ .success = w.buffered() });
    try writer.flush();
}

const Behavior = enum { refusal_then_success, missing_capability, disconnect, truncate, script };
const Step = struct {
    request: t.Request,
    response: union(enum) {
        success: []const u8,
        refusal: struct { code: u32, text: []const u8 },
        disconnect,
    },
};

const Peer = struct {
    stream: std.Io.net.Stream,
    behavior: Behavior,
    steps: []const Step = &.{},
    features: []const []const u8 = &.{},
    failure: ?anyerror = null,
    done: std.Io.Event = .unset,

    fn worker(self: *Peer) void {
        defer self.done.set(io);
        defer self.stream.close(io);
        self.run() catch |err| {
            self.failure = err;
        };
    }

    fn run(self: *Peer) !void {
        var input: [512]u8 = undefined;
        var output: [512]u8 = undefined;
        var reader = self.stream.reader(io, &input);
        var writer = self.stream.writer(io, &output);
        {
            var hello = try takeRequest(&reader.interface, .hello, 0);
            defer hello.deinit();
            try e.expectEqualDeep(session.Hello{ .id = id, .target = target, .resume_id = true }, try session.Hello.parse(hello.payload));
            const welcome = try session.welcome(a, "test", scope.store_id, life);
            defer a.free(welcome);
            try adapter.send(&writer.interface, 512, .{ .kind = .answer, .operation = .hello, .number = 0 }, welcome);
            try writer.interface.flush();
        }
        {
            var discover = try takeRequest(&reader.interface, describe_op, 1);
            defer discover.deinit();
            try e.expectEqual(@as(u64, 0), discover.metadata.seen);
            try e.expectEqualDeep(@as([]const []const u8, &.{"atomic-commit"}), discover.transaction.request.describe.required);
            try describe(&writer.interface, if (self.behavior == .missing_capability) "read-at" else "atomic-commit", self.features);
            if (self.behavior == .missing_capability) return;
        }
        if (self.behavior == .script) {
            for (self.steps, 2..) |step, number| {
                const op: frame.Operation = @enumFromInt(@intFromEnum(std.meta.activeTag(step.request)));
                var request = try takeRequest(&reader.interface, op, number);
                defer request.deinit();
                try e.expectEqual(number - 1, request.metadata.seen);
                try e.expectEqualDeep(step.request, request.transaction.request);
                const meta: frame.Metadata = .{ .kind = .answer, .operation = op, .number = number };
                switch (step.response) {
                    .disconnect => return,
                    .refusal => |refusal| {
                        var answer = meta;
                        answer.code = refusal.code;
                        try adapter.sendTransactionAnswer(&writer.interface, .{ .mode = .transaction_v1 }, answer, .{ .refusal = refusal.text });
                    },
                    .success => |raw| {
                        // Keep the frame valid while deliberately changing the
                        // operation-specific response bytes under test.
                        const len: u32 = @intCast(4 + raw.len);
                        const header = try (frame.Header{ .metadata = meta, .length = len, .total = len }).encode(0);
                        try writer.interface.writeAll(&header);
                        try writer.interface.writeAll("\x00\x00\x00\x00");
                        try writer.interface.writeAll(raw);
                    },
                }
                try writer.interface.flush();
            }
            return;
        }
        {
            var first = try takeRequest(&reader.interface, watch_op, 2);
            defer first.deinit();
            try e.expectEqual(@as(u64, 1), first.metadata.seen);
        }
        switch (self.behavior) {
            .missing_capability, .script => unreachable,
            .disconnect => return,
            .truncate => {
                const header = try (frame.Header{
                    .metadata = .{ .kind = .answer, .operation = watch_op, .number = 2 },
                    .length = 4 + watch_answer.len,
                    .total = 4 + watch_answer.len,
                }).encode(0);
                try writer.interface.writeAll(&header);
                try writer.interface.writeAll("\x00\x00\x00\x00RTP");
                try writer.interface.flush();
                return;
            },
            .refusal_then_success => {},
        }
        try adapter.sendTransactionAnswer(&writer.interface, .{ .mode = .transaction_v1 }, .{
            .kind = .answer,
            .operation = watch_op,
            .number = 2,
            .code = 8,
        }, .{ .refusal = "Pending" });
        try writer.interface.flush();

        var second = try takeRequest(&reader.interface, watch_op, 3);
        defer second.deinit();
        try e.expectEqual(@as(u64, 2), second.metadata.seen);
        try adapter.sendTransactionAnswer(&writer.interface, .{ .mode = .transaction_v1 }, .{
            .kind = .answer,
            .operation = watch_op,
            .number = 3,
        }, .{ .success = watch_answer });
        try writer.interface.flush();

        var bye = try takeRequest(&reader.interface, .bye, 4);
        defer bye.deinit();
        try e.expectEqual(@as(u64, 3), bye.metadata.seen);
        try adapter.send(&writer.interface, 512, .{ .kind = .answer, .operation = .bye, .number = 4 }, "\x00\x00\x00\x00");
        try writer.interface.flush();
    }
};

const watch: t.Request = .{ .watch = .{ .scope = scope, .life = life, .after = 1, .credit = 17 } };

test "transaction client preserves typed refusal and visits each transport number once" {
    const streams = try sockets();
    var peer: Peer = .{ .stream = streams[1], .behavior = .refusal_then_success };
    const thread = std.Thread.spawn(.{}, Peer.worker, .{&peer}) catch |err| {
        streams[0].close(io);
        streams[1].close(io);
        return err;
    };
    var caller = client.Client.init(a, io, streams[0], scope, id);
    defer {
        caller.close();
        thread.join();
    }
    try e.expectError(error.HandshakeRequired, caller.call(watch));
    try caller.handshake(target, true);
    try e.expectEqual(life, caller.life);
    var invalid = watch;
    invalid.watch.credit = 0;
    try e.expectError(error.Malformed, caller.call(invalid));
    try e.expectError(error.Pending, caller.call(watch));
    const reply = try caller.call(watch);
    defer a.free(reply);
    try e.expectEqualStrings(watch_answer, reply);
    try caller.bye();
    try e.expectError(error.Closed, caller.call(watch));
    try peer.done.wait(io);
    if (peer.failure) |err| return err;
}

test "transaction client rejects a successful Describe missing the mandatory capability" {
    const streams = try sockets();
    var peer: Peer = .{ .stream = streams[1], .behavior = .missing_capability };
    const thread = std.Thread.spawn(.{}, Peer.worker, .{&peer}) catch |err| {
        streams[0].close(io);
        streams[1].close(io);
        return err;
    };
    var caller = client.Client.init(a, io, streams[0], scope, id);
    defer {
        caller.close();
        thread.join();
    }
    try e.expectError(error.FeatureUnsupported, caller.handshake(target, true));
    try e.expectError(error.Closed, caller.call(watch));
    try peer.done.wait(io);
    if (peer.failure) |err| return err;
}

test "transaction client fences on missing or truncated response after submission" {
    for ([_]Behavior{ .disconnect, .truncate }) |behavior| {
        const streams = try sockets();
        var peer: Peer = .{ .stream = streams[1], .behavior = behavior };
        const thread = std.Thread.spawn(.{}, Peer.worker, .{&peer}) catch |err| {
            streams[0].close(io);
            streams[1].close(io);
            return err;
        };
        var caller = client.Client.init(a, io, streams[0], scope, id);
        defer {
            caller.close();
            thread.join();
        }
        try caller.handshake(target, true);
        try e.expectError(error.OutcomeUnknown, caller.call(watch));
        try e.expectError(error.OutcomeUnknown, caller.call(watch));
        try e.expectError(error.OutcomeUnknown, caller.stage("must not be sent"));
        try e.expectError(error.OutcomeUnknown, caller.bye());
        try peer.done.wait(io);
        if (peer.failure) |err| return err;
    }
}

const digest: t.Digest = @splat(0xb1);
const root: t.Hash = .{ 0x1e, 0x20 } ++ @as(t.Digest, @splat(0xc1));
const resolve: t.Request = .{ .resolve = .{ .scope = scope, .client = id, .serial = 9, .digest = digest } };
const absent = "RTP1\x01\x00\x02\x01\x00" ++ id ++ "\x09\x00\x00\x00\x00\x00\x00\x00" ++ digest;
const commit: t.Commit = .{
    .scope = scope,
    .client = id,
    .serial = 9,
    .epoch = 1,
    .facts = &.{
        .{ .stream = "a", .sequence = 7, .kind = 1, .schema = 1, .payload = root },
        .{ .stream = "z", .sequence = 2, .kind = 1, .schema = 1, .payload = root },
    },
    .reply = root,
};

const ExpectedAnswer = union(enum) { success: []const u8, refusal: anyerror };

fn verifyScript(steps: []const Step, expected: []const ExpectedAnswer) !void {
    try verifyFeatures(&.{}, steps, expected);
}

fn verifyFeatures(features: []const []const u8, steps: []const Step, expected: []const ExpectedAnswer) !void {
    try e.expectEqual(steps.len, expected.len);
    const streams = try sockets();
    var peer: Peer = .{ .stream = streams[1], .behavior = .script, .steps = steps, .features = features };
    const thread = std.Thread.spawn(.{}, Peer.worker, .{&peer}) catch |err| {
        streams[0].close(io);
        streams[1].close(io);
        return err;
    };
    var caller = client.Client.init(a, io, streams[0], scope, id);
    defer {
        caller.close();
        thread.join();
    }
    try caller.handshake(target, true);
    for (steps, expected, 2..) |step, result, number| {
        switch (result) {
            .success => |want| {
                const reply = try caller.call(step.request);
                defer a.free(reply);
                try e.expectEqualSlices(u8, want, reply);
                try e.expectEqual(number, caller.seen);
            },
            .refusal => |want| {
                const reply = caller.call(step.request);
                defer if (reply) |bytes| a.free(bytes) else |_| {};
                try e.expectError(want, reply);
                if (want == error.OutcomeUnknown) {
                    try e.expectEqual(number - 1, caller.seen);
                    try e.expectError(error.OutcomeUnknown, caller.call(step.request));
                } else try e.expectEqual(number, caller.seen);
            },
        }
    }
    try peer.done.wait(io);
    if (peer.failure) |err| return err;
}

fn invalidReply(request: t.Request, bytes: []const u8) !void {
    try verifyScript(&.{.{ .request = request, .response = .{ .success = bytes } }}, &.{.{ .refusal = error.OutcomeUnknown }});
}

test "transaction client correlates committed and absent Resolve and fences on substitution" {
    const receipt = try outcome.encode(a, commit, digest, 11);
    defer a.free(receipt);
    var no_facts = commit;
    no_facts.facts = &.{};
    const no_spans = try outcome.encode(a, no_facts, digest, 11);
    defer a.free(no_spans);
    try verifyScript(&.{
        .{ .request = resolve, .response = .{ .success = receipt } },
        .{ .request = resolve, .response = .{ .success = no_spans } },
        .{ .request = resolve, .response = .{ .success = absent } },
    }, &.{ .{ .success = receipt }, .{ .success = no_spans }, .{ .success = absent } });
    try verifyScript(&.{.{ .request = resolve, .response = .disconnect }}, &.{.{ .refusal = error.OutcomeUnknown }});

    const bad = try a.alloc(u8, receipt.len + 1);
    defer a.free(bad);
    // Scope (each ID), client, serial, digest, generation, stream count,
    // stream order, span bounds and the durable reply's address type.
    for ([_]usize{ 4, 20, 36, 52, 68, 76, 108, 116, 145, 125, 133, receipt.len - 34 }) |offset| {
        @memcpy(bad[0..receipt.len], receipt);
        switch (offset) {
            108, 125 => @memset(bad[offset..][0..8], 0),
            116 => std.mem.writeInt(u32, bad[offset..][0..4], t.max_facts + 1, .little),
            145 => bad[offset] = 'a',
            133 => std.mem.writeInt(u64, bad[offset..][0..8], 7 + t.max_facts, .little),
            else => bad[offset] ^= 0x80,
        }
        try invalidReply(resolve, bad[0..receipt.len]);
    }
    @memcpy(bad[0..receipt.len], receipt);
    bad[receipt.len] = 0;
    try invalidReply(resolve, bad);
    try invalidReply(resolve, receipt[0 .. receipt.len - 1]);
    for ([_]usize{ 8, 9, 25, 33 }) |offset| {
        var altered = absent.*;
        altered[offset] ^= 1;
        try invalidReply(resolve, &altered);
    }
    try invalidReply(resolve, absent ++ "\x00");
    try invalidReply(resolve, absent[0 .. absent.len - 1]);
}

test "transaction client validates retire checkpoint watch and ReadAt response correlation" {
    const retire: t.Request = .{ .retire = .{ .scope = scope, .client = id, .through = 3, .expected_floor = 0 } };
    const checkpoint: t.Request = .{ .checkpoint = .{ .scope = scope, .generation = 6 } };
    const read: t.Request = .{ .read_at = .{ .scope = scope, .generation = 3, .keys = &.{ "a", "b" }, .credit = 40 } };
    const retire_body = "RTP1\x01\x00\x03\x01\x06\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00";
    const read_body = "RTR1\x01\x00\x05\x01\x03\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00" ++
        "\x01\x00\x00\x00a\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x01\x00\x00\x00a";
    const checkpoint_bytes = try wire.encode(a, checkpoint);
    defer a.free(checkpoint_bytes);
    const checkpoint_digest = wire.digest(checkpoint_bytes);
    var checkpoint_body: [150]u8 = @splat(0);
    checkpoint_body[0..16].* = "RTP1\x01\x00\x06\x01\x07\x00\x00\x00\x00\x00\x00\x00".*;
    checkpoint_body[16..50].* = root;
    checkpoint_body[118..150].* = checkpoint_digest;
    try verifyScript(&.{
        .{ .request = retire, .response = .{ .refusal = .{ .code = 6, .text = "FloorConflict" } } },
        .{ .request = checkpoint, .response = .{ .refusal = .{ .code = 6, .text = "StaleGeneration" } } },
        .{ .request = watch, .response = .{ .refusal = .{ .code = 7, .text = "CreditTooSmall" } } },
        .{ .request = read, .response = .{ .refusal = .{ .code = 8, .text = "GenerationUnavailable" } } },
        .{ .request = retire, .response = .{ .success = retire_body } },
        .{ .request = checkpoint, .response = .{ .success = &checkpoint_body } },
        .{ .request = watch, .response = .{ .success = watch_answer } },
        .{ .request = read, .response = .{ .success = read_body } },
    }, &.{
        .{ .refusal = error.FloorConflict }, .{ .refusal = error.StaleGeneration }, .{ .refusal = error.CreditTooSmall }, .{ .refusal = error.GenerationUnavailable },
        .{ .success = retire_body },         .{ .success = &checkpoint_body },      .{ .success = watch_answer },         .{ .success = read_body },
    });

    var bad_retire = retire_body.*;
    bad_retire[16] = 4;
    try invalidReply(retire, &bad_retire);
    for ([_]usize{ 8, 16, 50, 84, 118 }) |offset| {
        var bad_checkpoint = checkpoint_body;
        bad_checkpoint[offset] ^= 1;
        try invalidReply(checkpoint, &bad_checkpoint);
    }
    var bad_watch = watch_answer.*;
    bad_watch[9] = 1;
    try invalidReply(watch, &bad_watch);
    bad_watch = watch_answer.*;
    bad_watch[8] = 3;
    try invalidReply(watch, &bad_watch);
    for ([_]usize{ 8, 16, 24, 25, 33, 34, 39 }) |offset| {
        var bad_read = read_body.*;
        if (offset == 25) bad_read[offset] = 4 else bad_read[offset] ^= 1;
        try invalidReply(read, &bad_read);
    }
    var small_read = read;
    small_read.read_at.credit -= 1;
    try invalidReply(small_read, read_body);
    try verifyScript(&.{.{ .request = checkpoint, .response = .{ .refusal = .{ .code = 12, .text = "StaleGeneration" } } }}, &.{.{ .refusal = error.OutcomeUnknown }});
}

test "transaction client accepts a same-life forward refresh only for the negotiated gap" {
    const one = t.windowFeature(1);
    const two = t.windowFeature(2);
    var refresh = watch_answer.*;
    refresh[8] = 2;
    const steps = [_]Step{.{ .request = watch, .response = .{ .success = &refresh } }};
    const failure = [_]ExpectedAnswer{.{ .refusal = error.OutcomeUnknown }};
    try verifyFeatures(&.{&one}, &steps, &.{.{ .success = &refresh }});
    try verifyFeatures(&.{&two}, &steps, &failure);
    try verifyFeatures(&.{}, &steps, &failure);
    try verifyFeatures(&.{&one}, &.{.{ .request = watch, .response = .{ .success = watch_answer } }}, &failure);
    try e.expectError(error.Malformed, verifyFeatures(&.{&t.windowFeature(0)}, &.{}, &.{}));
    try e.expectError(error.Malformed, verifyFeatures(&.{ &one, &two }, &.{}, &.{}));
    try e.expectError(error.Malformed, verifyFeatures(&.{"watch-window-v1/000000000000000A"}, &.{}, &.{}));
    try e.expectError(error.Malformed, verifyFeatures(&.{"watch-window-v1/1"}, &.{}, &.{}));
    const max = std.math.maxInt(u64);
    try e.expectEqual(@as(?u64, max), try t.parseWindow(&t.windowFeature(max)));
    try e.expectEqual(@as(u64, 1), t.publicFloor(max, max));
    try e.expectEqual(@as(u64, max), t.publicFloor(max, 1));
    try e.expectEqual(@as(u64, 0), t.publicFloor(max, 0));
}
