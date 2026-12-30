const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const t = tx.types;
const server = @import("server/core.zig");
const listener = @import("server/listener.zig");
const client = @import("server/client.zig");
const adapter = @import("server/frame_adapter.zig");
const journal = @import("server/request_journal.zig");
const queue = @import("server/queue.zig");
const session = @import("server/session.zig");
const frame = adapter.frame;
const e = std.testing;
const io = e.io;
const a = e.allocator;

const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 16 };
const watch_op: frame.Operation = @enumFromInt(@intFromEnum(t.Operation.watch));
const describe_op: frame.Operation = @enumFromInt(@intFromEnum(t.Operation.describe));
const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } };

fn access(client_id: u8) tx.Access {
    return .{
        .scope = scope,
        .authority = config.authority,
        .epoch = config.epoch,
        .client = @splat(client_id),
        .read = true,
        .write = true,
        .maintain = true,
    };
}

const Worker = struct {
    core: *server.Core,
    stream: std.Io.net.Stream,
    identity: tx.Access,
    done: std.Io.Event = .unset,
    failure: ?anyerror = null,

    fn start(self: *Worker, core: *server.Core, endpoint: *listener.Listener, identity: tx.Access) !std.Thread {
        self.* = .{ .core = core, .stream = try endpoint.accept(), .identity = identity };
        errdefer self.stream.close(io);
        return std.Thread.spawn(.{}, run, .{self});
    }

    fn run(self: *Worker) void {
        defer self.done.set(io);
        defer self.stream.close(io);
        self.core.serve(self.stream, self.identity) catch |err| {
            self.failure = err;
        };
    }
};

fn awaitParked(condition: *const std.Io.Condition) !void {
    const start = std.Io.Clock.Timestamp.now(io, .awake);
    const deadline = start.addDuration(.{ .raw = .fromSeconds(5), .clock = .awake });
    while (condition.state.load(.acquire).waiters == 0) {
        if (deadline.durationTo(.now(io, .awake)).raw.nanoseconds >= 0) return error.Timeout;
        try std.Io.sleep(io, .fromMilliseconds(1), .awake);
    }
}

fn send(w: *std.Io.Writer, number: u64, seen: u64, q: t.Request) !void {
    try adapter.sendTransactionRequest(a, w, .{ .mode = .transaction_v1 }, number, seen, q);
    try w.flush();
}

fn receive(r: *std.Io.Reader, op: frame.Operation, number: u64) !adapter.Message {
    const received = (try adapter.receive(a, r, .{
        .kind = .answer,
        .mode = if (number == 0) .rural1 else .transaction_v1,
        .order = if (number == 0) .hello else .{ .exact = number },
        .expected_operation = op,
    })) orelse return error.MissingTestAnswer;
    return switch (received) {
        .message => |value| value,
        .refusal => |failure| failure.reason,
    };
}

fn watch(life: t.Id, after: u64) t.Request {
    return .{ .watch = .{ .scope = scope, .life = life, .after = after, .credit = 17 } };
}

fn expectReleased(core: *server.Core, caller: tx.Access) !void {
    core.lock.lockUncancelable(io);
    defer core.lock.unlock(io);
    try e.expectEqual(0, (try core.scheduler.principalUsage(caller.client, .control)).requests);
}

test "transaction watch loss keeps pipeline bytes and releases an abandoned idle watch" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.dir.realPath(io, &path)];
    try tx.create(a, io, tmp.dir, "home", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "home", config);
    defer store.close();
    const identity = access(5);
    var core = try server.Core.init(&store, "local", &.{identity.client});
    defer core.deinit();
    var endpoint = try listener.Listener.bind(io, store.directory.dir, runtime);
    defer endpoint.close();

    const stream_socket = try listener.connect(io, store.directory.dir, runtime);
    var caller = client.Client.init(a, io, stream_socket, scope, identity.client);
    defer caller.close();
    var peer: Worker = undefined;
    const worker = try peer.start(&core, &endpoint, identity);
    defer worker.join();
    defer store.stop();
    defer caller.close();
    try caller.handshake(endpoint.owner, false);

    var output: [512]u8 = undefined;
    var input: [512]u8 = undefined;
    var writer = stream_socket.writer(io, &output);
    var reader = stream_socket.reader(io, &input);
    try send(&writer.interface, 2, 1, watch(caller.life, 0));
    try awaitParked(&store.changed);
    try send(&writer.interface, 3, 1, .{ .describe = .{ .scope = scope } });

    const hash = try store.stage(identity, "advance pending watch");
    const result = try store.commit(identity, .{
        .scope = scope,
        .client = identity.client,
        .epoch = config.epoch,
        .serial = 1,
        .reply = hash,
    });
    defer result.deinit(a);
    {
        var advanced = try receive(&reader.interface, watch_op, 2);
        defer advanced.deinit();
        try e.expectEqual(@as(u32, 0), advanced.metadata.code);
        try e.expectEqual(@as(u8, 1), advanced.transaction.answer.success[8]);
        try e.expectEqual(result.generation, std.mem.readInt(u64, advanced.transaction.answer.success[9..17], .little));
        var pipelined = try receive(&reader.interface, describe_op, 3);
        defer pipelined.deinit();
        try e.expectEqual(@as(u32, 0), pipelined.metadata.code);
    }

    try send(&writer.interface, 4, 3, watch(caller.life, result.generation));
    try awaitParked(&store.changed);
    caller.close();
    try peer.done.waitTimeout(io, timeout);
    if (peer.failure) |err| return err;
    try e.expectEqual(0, store.changed.state.load(.acquire).waiters);
    try e.expectEqual(result.generation, (try store.describe(identity, .{ .scope = scope })).generation);
    try expectReleased(&core, identity);
}

test "transaction watch loss fences a failed BYE journal and wakes a different client" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.dir.realPath(io, &path)];
    try tx.create(a, io, tmp.dir, "home", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "home", config);
    defer store.close();
    const observing = access(5);
    const departing = access(6);
    var core = try server.Core.init(&store, "local", &.{ observing.client, departing.client });
    defer core.deinit();
    var endpoint = try listener.Listener.bind(io, store.directory.dir, runtime);
    defer endpoint.close();

    const observer_socket = try listener.connect(io, store.directory.dir, runtime);
    var observer = client.Client.init(a, io, observer_socket, scope, observing.client);
    defer observer.close();
    var watching: Worker = undefined;
    const watcher = try watching.start(&core, &endpoint, observing);
    defer watcher.join();
    defer store.stop();
    defer observer.close();
    try observer.handshake(endpoint.owner, false);

    const departing_socket = try listener.connect(io, store.directory.dir, runtime);
    var departing_client = client.Client.init(a, io, departing_socket, scope, departing.client);
    defer departing_client.close();
    var leaving: Worker = undefined;
    const leaver = try leaving.start(&core, &endpoint, departing);
    defer leaver.join();
    defer departing_client.close();
    try departing_client.handshake(endpoint.owner, false);

    var output: [512]u8 = undefined;
    var writer = observer_socket.writer(io, &output);
    try send(&writer.interface, 2, 1, watch(observer.life, 0));
    try awaitParked(&store.changed);

    const read_only = try core.registry.dir.openFile(io, journal.name, .{ .mode = .read_only });
    defer read_only.close(io);
    const original = blk: {
        core.registry.mutex.lockUncancelable(io);
        defer core.registry.mutex.unlock(io);
        const file = core.registry.log.file;
        core.registry.log.file = read_only;
        break :blk file;
    };
    defer {
        core.registry.mutex.lockUncancelable(io);
        defer core.registry.mutex.unlock(io);
        core.registry.log.file = original;
    }

    try e.expectError(error.OutcomeUnknown, departing_client.bye());
    try leaving.done.waitTimeout(io, timeout);
    try watching.done.waitTimeout(io, timeout);
    try e.expectEqual(@as(?anyerror, error.OutcomeUnknown), leaving.failure);
    try e.expectEqual(@as(?anyerror, error.OutcomeUnknown), watching.failure);
    try e.expectError(error.Closed, store.describe(observing, .{ .scope = scope }));
    try e.expectEqual(0, store.changed.state.load(.acquire).waiters);
    try expectReleased(&core, observing);
    try expectReleased(&core, departing);
    const stopped = core.pressure();
    try e.expect(stopped.fenced and stopped.queue.closing);
    try e.expect(!stopped.busy and stopped.turn_age_ns == null);
    try e.expectEqual(0, stopped.connections);
    try e.expectEqual(0, stopped.watching + stopped.replying + stopped.waiting_for_credit);
    try e.expectEqual(0, stopped.queue.in_flight + stopped.queue.reserved + stopped.queue.queued);
}

fn occupyControl(core: *server.Core, identity: tx.Access) !queue.Ticket {
    const start = std.Io.Clock.Timestamp.now(io, .awake);
    const deadline = start.addDuration(.{ .raw = .fromSeconds(5), .clock = .awake });
    while (true) {
        const ticket = blk: {
            core.lock.lockUncancelable(io);
            defer core.lock.unlock(io);
            break :blk core.scheduler.reserve(identity.client, .control, .{ .payload = 0, .storage = 0 });
        };
        return ticket catch |err| switch (err) {
            error.Backpressure => {
                if (deadline.durationTo(.now(io, .awake)).raw.nanoseconds >= 0) return error.Timeout;
                try std.Io.sleep(io, .fromMilliseconds(1), .awake);
                continue;
            },
            else => err,
        };
    }
}

fn releaseControl(core: *server.Core, ticket: queue.Ticket) !void {
    core.lock.lockUncancelable(io);
    defer core.lock.unlock(io);
    _ = try core.scheduler.cancel(ticket);
    core.changed.broadcast(io);
}

test "transaction watch loss capacity suspension resumes and disconnect abandons a partial body" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.dir.realPath(io, &path)];
    try tx.create(a, io, tmp.dir, "home", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "home", config);
    defer store.close();
    const identity = access(5);
    var core = try server.Core.init(&store, "local", &.{identity.client});
    defer core.deinit();
    core.scheduler.limits.control.principal.requests = 1;
    var endpoint = try listener.Listener.bind(io, store.directory.dir, runtime);
    defer endpoint.close();

    const stream_socket = try listener.connect(io, store.directory.dir, runtime);
    var caller = client.Client.init(a, io, stream_socket, scope, identity.client);
    defer caller.close();
    var peer: Worker = undefined;
    const worker = try peer.start(&core, &endpoint, identity);
    defer worker.join();
    defer store.stop();
    defer caller.close();
    try caller.handshake(endpoint.owner, false);

    var output: [512]u8 = undefined;
    var input: [512]u8 = undefined;
    var writer = stream_socket.writer(io, &output);
    var reader = stream_socket.reader(io, &input);
    const q: t.Request = .{ .describe = .{ .scope = scope } };
    {
        const hold = try occupyControl(&core, identity);
        errdefer releaseControl(&core, hold) catch {};
        try send(&writer.interface, 2, 1, q);
        try awaitParked(&core.changed);
        const blocked = core.pressure();
        try e.expectEqual(1, blocked.waiting_for_credit);
        try e.expectEqual(1, blocked.queue.reserved);
        try e.expectEqual(0, blocked.queue.queued);
        try e.expectEqual(0, blocked.global_refusals);
        try e.expect(!blocked.busy);
        try releaseControl(&core, hold);
    }
    {
        var answered = try receive(&reader.interface, describe_op, 2);
        defer answered.deinit();
        try e.expectEqual(@as(u32, 0), answered.metadata.code);
    }
    const hold = try occupyControl(&core, identity);
    errdefer releaseControl(&core, hold) catch {};
    const raw = try tx.wire.encode(a, q);
    defer a.free(raw);
    const length: u32 = @intCast(raw.len);
    const header = try (frame.Header{
        .metadata = .{ .kind = .request, .operation = describe_op, .number = 3, .seen = 2 },
        .length = length,
        .total = length,
    }).encode(0);
    try writer.interface.writeAll(&header);
    try writer.interface.flush();
    try awaitParked(&core.changed);
    try e.expectEqual(1, core.pressure().waiting_for_credit);
    caller.close();
    try peer.done.waitTimeout(io, timeout);
    if (peer.failure) |err| return err;
    try e.expectEqual(0, core.pressure().waiting_for_credit);
    try releaseControl(&core, hold);
    try expectReleased(&core, identity);
}

test "transaction watch loss HELLO returns a definite host policy refusal" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.dir.realPath(io, &path)];
    try tx.create(a, io, tmp.dir, "home", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "home", config);
    defer store.close();
    var denied = access(5);
    denied.authority[0] ^= 1;
    var core = try server.Core.init(&store, "local", &.{denied.client});
    defer core.deinit();
    var endpoint = try listener.Listener.bind(io, store.directory.dir, runtime);
    defer endpoint.close();

    const stream_socket = try listener.connect(io, store.directory.dir, runtime);
    var caller = client.Client.init(a, io, stream_socket, scope, denied.client);
    defer caller.close();
    var peer: Worker = undefined;
    const worker = try peer.start(&core, &endpoint, denied);
    defer worker.join();
    defer caller.close();
    try e.expectError(error.AccessDenied, caller.handshake(endpoint.owner, false));
    try peer.done.waitTimeout(io, timeout);
    if (peer.failure) |err| return err;
    try expectReleased(&core, denied);
}

test "transaction watch loss requires an exact first request number and monotone seen" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.dir.realPath(io, &path)];
    try tx.create(a, io, tmp.dir, "home", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "home", config);
    defer store.close();
    const identity = access(5);
    var core = try server.Core.init(&store, "local", &.{identity.client});
    defer core.deinit();
    var endpoint = try listener.Listener.bind(io, store.directory.dir, runtime);
    defer endpoint.close();

    for ([_]bool{ false, true }) |resumed| {
        const socket = try listener.connect(io, store.directory.dir, runtime);
        defer socket.close(io);
        var peer: Worker = undefined;
        const worker = try peer.start(&core, &endpoint, identity);
        defer worker.join();
        defer socket.shutdown(io, .both) catch {};
        var buffers: [2][512]u8 = undefined;
        var writer = socket.writer(io, &buffers[0]);
        var reader = socket.reader(io, &buffers[1]);
        const hello: session.Hello = .{ .id = identity.client, .resume_id = resumed, .target = endpoint.owner };
        try adapter.send(&writer.interface, 40, .{ .kind = .request, .operation = .hello, .number = 0 }, &hello.encode());
        try writer.interface.flush();

        var welcome = try receive(&reader.interface, .hello, 0);
        defer welcome.deinit();
        try e.expectEqual(@as(u32, 0), welcome.metadata.code);

        const q: t.Request = .{ .describe = .{ .scope = scope, .required = &.{"atomic-commit"} } };
        if (!resumed) {
            try send(&writer.interface, 2, 0, q);
            try peer.done.waitTimeout(io, timeout);
            try e.expectEqual(@as(?anyerror, error.NumberOutOfOrder), peer.failure);
        } else {
            for (1..3) |number| {
                try send(&writer.interface, number, number - 1, q);
                var accepted = try receive(&reader.interface, describe_op, number);
                defer accepted.deinit();
                try e.expectEqual(@as(u32, 0), accepted.metadata.code);
            }
            try send(&writer.interface, 3, 0, q);
            var rejected = try receive(&reader.interface, describe_op, 3);
            defer rejected.deinit();
            try e.expectEqualStrings("NumberOutOfOrder", rejected.transaction.answer.refusal);
            try peer.done.waitTimeout(io, timeout);
            if (peer.failure) |err| return err;
        }
    }
}

test "transaction watch loss pressure separates bulk from a reserved control header" {
    const Probe = struct {
        caller: *client.Client,
        operation: union(enum) {
            handshake: listener.Identity,
            bulk_then_describe,
        },
        done: std.Io.Event = .unset,
        failure: ?anyerror = null,
        staged: ?t.Hash = null,

        fn run(self: *@This()) void {
            defer self.done.set(io);
            self.perform() catch |err| {
                self.failure = err;
            };
        }

        fn perform(self: *@This()) !void {
            switch (self.operation) {
                .handshake => |target| try self.caller.handshake(target, false),
                .bulk_then_describe => {
                    self.staged = try self.caller.stage("bulk lane with a full control lane");
                    if (self.caller.call(.{ .describe = .{ .scope = scope } })) |raw| {
                        a.free(raw);
                        return error.ExpectedCapacityRefusal;
                    } else |err| {
                        try e.expectEqual(error.ServerMemoryFull, err);
                    }
                    try e.expect(self.caller.state != .fenced);
                },
            }
        }

        fn bounded(self: *@This()) !void {
            var cancellation = self.caller.stream.?;
            const fd = std.c.fcntl(cancellation.socket.handle, std.c.F.DUPFD_CLOEXEC, @as(c_int, 0));
            if (fd < 0) return error.SocketDuplicateFailed;
            cancellation.socket.handle = fd;
            defer cancellation.close(io);
            const thread = try std.Thread.spawn(.{}, run, .{self});
            defer thread.join();
            self.done.waitTimeout(io, timeout) catch |err| {
                // A failed admission that parks instead of refusing cannot
                // strand the test thread or close another worker's descriptor.
                cancellation.shutdown(io, .both) catch {};
                return err;
            };
            if (self.failure) |err| return err;
        }

        fn awaitControl(core: *server.Core, requests: u16) !server.Pressure {
            const start = std.Io.Clock.Timestamp.now(io, .awake);
            const limit = start.addDuration(.{ .raw = .fromSeconds(5), .clock = .awake });
            while (true) {
                const pressure = core.pressure();
                if (pressure.queue.control.requests == requests) return pressure;
                if (limit.durationTo(.now(io, .awake)).raw.nanoseconds >= 0) return error.Timeout;
                try std.Io.sleep(io, .fromMilliseconds(1), .awake);
            }
        }
    };

    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.dir.realPath(io, &path)];
    try tx.create(a, io, tmp.dir, "home", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "home", config);
    defer store.close();
    const first_id = access(5);
    const second_id = access(6);
    var core = try server.Core.init(&store, "local", &.{ first_id.client, second_id.client });
    defer core.deinit();
    core.scheduler.limits.control.global.requests = 1;
    var endpoint = try listener.Listener.bind(io, store.directory.dir, runtime);
    defer endpoint.close();

    const first_socket = try listener.connect(io, store.directory.dir, runtime);
    var first = client.Client.init(a, io, first_socket, scope, first_id.client);
    defer first.close();
    var first_peer: Worker = undefined;
    const first_worker = try first_peer.start(&core, &endpoint, first_id);
    defer {
        first.close();
        first_worker.join();
    }
    var first_hello: Probe = .{ .caller = &first, .operation = .{ .handshake = endpoint.owner } };
    try first_hello.bounded();
    _ = try Probe.awaitControl(&core, 0);

    const second_socket = try listener.connect(io, store.directory.dir, runtime);
    var second = client.Client.init(a, io, second_socket, scope, second_id.client);
    defer second.close();
    var second_peer: Worker = undefined;
    const second_worker = try second_peer.start(&core, &endpoint, second_id);
    defer {
        second.close();
        second_worker.join();
    }
    var second_hello: Probe = .{ .caller = &second, .operation = .{ .handshake = endpoint.owner } };
    try second_hello.bounded();
    const baseline = try Probe.awaitControl(&core, 0);
    try e.expectEqual(2, baseline.connections);
    try e.expectEqual(0, baseline.global_refusals);

    const operation: frame.Operation = @enumFromInt(@intFromEnum(t.Operation.commit));
    const header = try (frame.Header{
        .metadata = .{ .kind = .request, .operation = operation, .number = 2, .seen = 1 },
        .length = 400,
        .total = 400,
    }).encode(0);
    var output: [512]u8 = undefined;
    var writer = first_socket.writer(io, &output);
    try writer.interface.writeAll(&header);
    try writer.interface.flush();

    const partial = try Probe.awaitControl(&core, 1);
    try e.expectEqual(1, partial.queue.reserved);
    try e.expectEqual(400, partial.queue.control.payload);
    try e.expectEqual(400 + t.max_request, partial.queue.control.storage);
    try e.expectEqual(0, partial.queue.queued + partial.queue.in_flight);
    try e.expect(!partial.busy and partial.turn_age_ns == null);
    try e.expectEqual(0, partial.waiting_for_credit);

    var independent: Probe = .{ .caller = &second, .operation = .bulk_then_describe };
    try independent.bounded();
    const staged = independent.staged orelse return error.MissingBulkStage;
    try e.expect(try store.directory.data.has(staged));
    try second_peer.done.waitTimeout(io, timeout);
    if (second_peer.failure) |err| return err;
    const refused = core.pressure();
    try e.expectEqual(baseline.global_refusals + 1, refused.global_refusals);
    try e.expectEqual(partial.queue.control, refused.queue.control);
    try e.expectEqual(1, refused.queue.reserved);
    try e.expectEqual(0, refused.queue.bulk.requests);
    try e.expectEqual(0, refused.waiting_for_credit);
    try e.expect(!refused.busy and !refused.fenced);

    first.close();
    try first_peer.done.waitTimeout(io, timeout);
    // The body is deliberately absent. EOF can reach the decoder before
    // the independent disconnect monitor records the same socket loss.
    if (first_peer.failure) |err| if (err != error.Truncated) return err;
    const drained = core.pressure();
    try e.expectEqual(0, drained.connections + drained.handshakes + drained.waiting_for_credit);
    try e.expectEqual(0, drained.queue.reserved + drained.queue.queued + drained.queue.in_flight);
    try e.expectEqual(queue.Usage{}, drained.queue.control);
    try e.expectEqual(queue.Usage{}, drained.queue.bulk);
    try e.expectEqual(queue.Usage{}, drained.queue.cleanup);
    try e.expectEqual(refused.global_refusals, drained.global_refusals);
    try e.expect(!drained.busy and !drained.fenced);
    const persisted = try store.describe(first_id, .{ .scope = scope });
    try e.expectEqual(0, persisted.generation);
    try e.expectEqual(0, persisted.live_replies);
}
