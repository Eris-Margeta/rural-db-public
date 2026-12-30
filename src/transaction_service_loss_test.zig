//! Exercise durable lost replies on an isolated local UNIX socket.
const std = @import("std");
const builtin = @import("builtin");
const tx = @import("storage/transaction_commit.zig");
const g = tx.types.grants;
const t = tx.types;
const slots = @import("storage/transaction_slots.zig");
const outcome = @import("storage/transaction_outcome.zig");
const adapter = @import("server/frame_adapter.zig");
const listener = @import("server/listener.zig");
const session = @import("server/session.zig");
const Core = @import("server/core.zig").Core;

const testing = std.testing;
const Io = std.Io;
const a = testing.allocator;
const io = testing.io;
const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = 16 };
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = @splat(5), .authority = config.authority, .read = true, .write = true, .maintain = true };
const resource: g.ResourceKey = .{ .account_id = @splat(6), .unit_id = @splat(7) };
const root_id: t.Id = @splat(8);
const reservation: g.Allocation = .{
    .scope = scope,
    .resource = resource,
    .reservation_id = @splat(9),
    .parent_reservation_id = root_id,
    .previous_generation = 1,
    .operation = .reserve,
    .quantity = 31,
};
const allocations = [_]g.Allocation{reservation};
const leaf = "store";
const node = "node";
const send_options: adapter.SendOptions = .{ .mode = .transaction_v1 };

const Runtime = struct {
    parent: Io.Dir,
    dir: Io.Dir,
    name: ["rural-svc-test-".len + 16]u8,

    fn create() !Runtime {
        // Keep socket paths short even in a deeply nested checkout.
        const parent = try Io.Dir.openDirAbsolute(io, "/tmp", .{});
        errdefer parent.close(io);
        var random: [8]u8 = undefined;
        try io.randomSecure(&random);
        const name = "rural-svc-test-".* ++ std.fmt.bytesToHex(random, .lower);
        try parent.createDir(io, &name, .fromMode(0o700));
        errdefer parent.deleteTree(io, &name) catch {};
        const dir = try parent.openDir(io, &name, .{ .follow_symlinks = false });
        return .{ .parent = parent, .dir = dir, .name = name };
    }

    fn close(self: Runtime) void {
        self.dir.close(io);
        self.parent.deleteTree(io, &self.name) catch {};
        self.parent.close(io);
    }
};

const Gate = struct {
    synced: Io.Event = .unset,
    advance: Io.Event = .unset,

    fn visit(context: *anyopaque, step: slots.Step) !void {
        if (step != .directory_sync) return;
        const self: *Gate = @ptrCast(@alignCast(context));
        self.synced.set(io);
        self.advance.waitUncancelable(io);
    }
};

const Worker = struct {
    core: *Core,
    peer: Io.net.Stream,
    failure: ?anyerror = null,

    fn run(self: *Worker) void {
        defer self.peer.close(io);
        self.core.serve(self.peer, access) catch |err| {
            self.failure = err;
        };
    }
};

const Connection = struct {
    client: ?Io.net.Stream,
    thread: ?std.Thread,

    fn start(worker: *Worker, core: *Core, endpoint: *listener.Listener, xdg: []const u8) !Connection {
        const client = try listener.connect(io, core.store.directory.dir, xdg);
        errdefer client.close(io);
        const peer = try endpoint.accept();
        errdefer peer.close(io);
        worker.* = .{ .core = core, .peer = peer };
        const thread = try std.Thread.spawn(.{}, Worker.run, .{worker});
        return .{ .client = client, .thread = thread };
    }

    fn disconnect(self: *Connection) void {
        if (self.client) |client| {
            client.close(io);
            self.client = null;
        }
    }

    fn finish(self: *Connection) void {
        self.disconnect();
        if (self.thread) |thread| {
            thread.join();
            self.thread = null;
        }
    }
};

fn response(reader: *Io.Reader, options: adapter.ReceiveOptions) !adapter.Message {
    return switch ((try adapter.receive(a, reader, options)) orelse return error.MissingTestAnswer) {
        .message => |message| message,
        .refusal => |failure| failure.reason,
    };
}

fn hello(writer: *Io.Writer, reader: *Io.Reader, store: *tx.Store, resume_id: bool) !void {
    const greeting: session.Hello = .{
        .id = access.client,
        .target = try listener.identity(store.directory.dir),
        .resume_id = resume_id,
    };
    try adapter.send(writer, 40, .{ .kind = .request, .operation = .hello, .number = 0 }, &greeting.encode());
    try writer.flush();
    var welcome = try response(reader, .{ .kind = .answer, .order = .hello });
    defer welcome.deinit();
    try testing.expectEqual(0, welcome.metadata.code);
    const expected = try session.welcome(a, node, scope.store_id, store.life);
    defer a.free(expected);
    try testing.expectEqualSlices(u8, expected, welcome.payload);
}

fn sendRequest(writer: *Io.Writer, number: u64, request: t.Request) !void {
    try adapter.sendTransactionRequest(a, writer, send_options, number, number - 1, request);
    try writer.flush();
}

fn receiveAnswer(reader: *Io.Reader, number: u64, operation: t.Operation) !adapter.Message {
    return response(reader, .{
        .kind = .answer,
        .mode = .transaction_v1,
        .order = .{ .exact = number },
        .expected_operation = @enumFromInt(@intFromEnum(operation)),
    });
}

fn expectDiscoveryRefusal(reader: *Io.Reader, number: u64, operation: t.Operation) !void {
    var denied = try receiveAnswer(reader, number, operation);
    defer denied.deinit();
    try testing.expectEqual(8, denied.metadata.code);
    try testing.expectEqualStrings("DescribeRequired", denied.transaction.answer.refusal);
}

fn discover(writer: *Io.Writer, reader: *Io.Reader, number: u64) !void {
    try sendRequest(writer, number, .{ .describe = .{ .scope = scope, .required = &.{"atomic-commit"} } });
    var description = try receiveAnswer(reader, number, .describe);
    defer description.deinit();
    try testing.expectEqual(0, description.metadata.code);
    try testing.expect(std.mem.indexOf(u8, description.transaction.answer.success, "atomic-commit") != null);
}

fn reserve(reply: t.Hash) t.Commit {
    return .{ .scope = scope, .client = access.client, .epoch = access.epoch, .serial = 1, .allocations = &allocations, .reply = reply };
}

fn resolve(request: t.Commit) !t.Resolve {
    const raw = try tx.wire.encode(a, .{ .commit = request });
    defer a.free(raw);
    return .{ .scope = scope, .client = access.client, .serial = request.serial, .digest = tx.wire.digest(raw) };
}

fn expectSingleDebit(store: *tx.Store) !void {
    const described = try store.describe(access, .{ .scope = scope });
    try testing.expectEqual(1, described.generation);
    try testing.expectEqual(1, described.live_replies);
    const root = (try store.balance(access, resource, root_id)) orelse return error.MissingTestGrant;
    try testing.expectEqual(100 - reservation.quantity, root.free);
    try testing.expectEqual(reservation.quantity, root.direct);
    try testing.expectEqual(0, root.spent);
    try testing.expectEqual(2, root.generation);
    const child = (try store.balance(access, resource, reservation.reservation_id)) orelse return error.MissingTestGrant;
    try testing.expectEqual(reservation.quantity, child.free);
    try testing.expectEqual(1, child.generation);
}

fn loseReply(parent: Io.Dir, xdg: []const u8) !t.Commit {
    var store = try tx.open(a, io, parent, leaf, config);
    defer store.close();
    const request = reserve(try store.stage(access, "durable service reply"));
    var core = try Core.init(&store, node, &.{access.client});
    defer core.deinit();
    var endpoint = try listener.Listener.bind(io, store.directory.dir, xdg);
    defer endpoint.close();

    var gate: Gate = .{};
    store.hook = .{ .context = &gate, .visit = Gate.visit };
    var worker: Worker = undefined;
    var connection = try Connection.start(&worker, &core, &endpoint, xdg);
    defer connection.finish();
    defer gate.advance.set(io);
    const client = connection.client.?;
    var input_storage: [1024]u8 = undefined;
    var output_storage: [1024]u8 = undefined;
    var input = client.reader(io, &input_storage);
    var output = client.writer(io, &output_storage);

    try hello(&output.interface, &input.interface, &store, false);
    try sendRequest(&output.interface, 1, .{ .resolve = try resolve(request) });
    try expectDiscoveryRefusal(&input.interface, 1, .resolve);
    try sendRequest(&output.interface, 2, .{ .describe = .{ .scope = scope } });
    try expectDiscoveryRefusal(&input.interface, 2, .describe);
    try discover(&output.interface, &input.interface, 3);

    try sendRequest(&output.interface, 4, .{ .commit = request });
    try gate.synced.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } });
    // Publication is durable, and the worker cannot have sent a reply yet.
    try client.shutdown(io, .both);
    connection.disconnect();
    gate.advance.set(io);
    connection.finish();
    try testing.expectEqual(@as(?anyerror, error.WriteFailed), worker.failure);
    try expectSingleDebit(&store);
    return request;
}

fn resumeAndReplay(parent: Io.Dir, xdg: []const u8, request: t.Commit) !void {
    var store = try tx.open(a, io, parent, leaf, config);
    defer store.close();
    try expectSingleDebit(&store);
    const query = try resolve(request);
    const saved = (try store.resolve(access, query)) orelse return error.MissingTestAnswer;
    defer saved.deinit(a);
    try outcome.verify(saved.bytes, request, query.digest, 1);

    var core = try Core.init(&store, node, &.{access.client});
    defer core.deinit();
    var endpoint = try listener.Listener.bind(io, store.directory.dir, xdg);
    defer endpoint.close();
    var worker: Worker = undefined;
    var connection = try Connection.start(&worker, &core, &endpoint, xdg);
    defer connection.finish();
    const client = connection.client.?;
    var input_storage: [1024]u8 = undefined;
    var output_storage: [1024]u8 = undefined;
    var input = client.reader(io, &input_storage);
    var output = client.writer(io, &output_storage);
    try hello(&output.interface, &input.interface, &store, true);
    try discover(&output.interface, &input.interface, 1);

    try sendRequest(&output.interface, 2, .{ .commit = request });
    var retry = try receiveAnswer(&input.interface, 2, .commit);
    defer retry.deinit();
    try testing.expectEqual(0, retry.metadata.code);
    try testing.expectEqualSlices(u8, saved.bytes, retry.transaction.answer.success);

    try sendRequest(&output.interface, 3, .{ .resolve = query });
    var resolved = try receiveAnswer(&input.interface, 3, .resolve);
    defer resolved.deinit();
    try testing.expectEqual(0, resolved.metadata.code);
    try testing.expectEqualSlices(u8, saved.bytes, resolved.transaction.answer.success);

    try sendRequest(&output.interface, 5, .{ .commit = request });
    try testing.expectEqual(null, try adapter.receive(a, &input.interface, .{ .kind = .answer, .mode = .transaction_v1 }));
    connection.finish();
    try testing.expectEqual(@as(?anyerror, error.NumberOutOfOrder), worker.failure);
    try expectSingleDebit(&store);
}

test "transaction service resumes a lost committed reply with exactly one debit" {
    if (comptime !builtin.link_libc or (builtin.os.tag != .macos and builtin.os.tag != .linux)) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const runtime = try Runtime.create();
    defer runtime.close();
    var path: [256]u8 = undefined;
    const xdg = path[0..try runtime.dir.realPath(io, &path)];
    try tx.create(a, io, tmp.dir, leaf, config, &.{.{ .resource = resource, .id = root_id, .maximum = 100 }});
    const request = try loseReply(tmp.dir, xdg);
    try resumeAndReplay(tmp.dir, xdg, request);
}
