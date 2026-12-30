//! Negotiated local transaction service against the same embedded domain.
const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const t = tx.types;
const server = @import("server/core.zig");
const client = @import("server/client.zig");
const listener = @import("server/listener.zig");
const e = std.testing;
const a = e.allocator;
const io = e.io;
const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 3, .authority = @splat(4), .max_replies = 64 };
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .authority = config.authority, .client = @splat(5), .read = true, .write = true, .maintain = true };

const test_timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } };

fn deadline() std.Io.Clock.Timestamp {
    return std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .clock = .awake, .raw = .fromSeconds(5) });
}

fn pollPause(limit: std.Io.Clock.Timestamp) !void {
    if (limit.durationTo(.now(io, .awake)).raw.nanoseconds >= 0) return error.Timeout;
    try std.Io.sleep(io, .fromMilliseconds(1), .awake);
}

fn expectDrained(pressure: server.Pressure) !void {
    try e.expectEqual(0, pressure.connections);
    try e.expectEqual(0, pressure.handshakes);
    try e.expectEqual(0, pressure.watching);
    try e.expectEqual(0, pressure.replying);
    try e.expectEqual(0, pressure.waiting_for_credit);
    try e.expect(!pressure.busy and !pressure.fenced and !pressure.queue.closing);
    try e.expectEqual(@as(?u64, null), pressure.turn_age_ns);
    try e.expectEqualDeep(@as(@TypeOf(pressure.queue.control), .{}), pressure.queue.control);
    try e.expectEqualDeep(@as(@TypeOf(pressure.queue.bulk), .{}), pressure.queue.bulk);
    try e.expectEqualDeep(@as(@TypeOf(pressure.queue.cleanup), .{}), pressure.queue.cleanup);
    try e.expectEqual(0, pressure.queue.reserved);
    try e.expectEqual(0, pressure.queue.queued);
    try e.expectEqual(0, pressure.queue.in_flight);
    try e.expectEqual(0, pressure.queue.runnable_principals);
    try e.expectEqual(0, pressure.queue.max_current_head_wait_turns);
    try e.expect(pressure.queue.metrics.max_head_wait_turns <= pressure.queue.head_wait_bound);
}

const Peer = struct {
    core: *server.Core,
    stream: std.Io.net.Stream,
    access: tx.Access,
    failure: ?anyerror = null,

    fn run(self: *Peer) void {
        defer self.stream.close(io);
        self.core.serve(self.stream, self.access) catch |err| {
            self.failure = err;
        };
    }

    fn start(self: *Peer, core: *server.Core, endpoint: *listener.Listener, caller: tx.Access) !std.Thread {
        self.* = .{ .core = core, .access = caller, .stream = try endpoint.accept() };
        errdefer self.stream.close(io);
        return std.Thread.spawn(.{}, run, .{self});
    }
};

test "transaction service real socket stage commit resolve and embedded retry" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.dir.realPath(io, &path)];
    try tx.create(a, io, tmp.dir, "home", config, &.{});
    var stored: ?[]u8 = null;
    defer if (stored) |b| a.free(b);
    var addr: t.Hash = undefined;
    var q: t.Commit = .{ .scope = scope, .client = access.client, .serial = 1, .epoch = config.epoch, .reply = undefined };
    const expected = [_]t.Expected{.{ .key = "head", .generation = 0 }};
    var writes = [_]t.Write{.{ .key = "head" }};
    q.expected = &expected;
    q.writes = &writes;
    {
        var store = try tx.open(a, io, tmp.dir, "home", config);
        defer store.close();
        var core = try server.Core.init(&store, "local", &.{access.client});
        defer core.deinit();
        var endpoint = try listener.Listener.bind(io, store.directory.dir, runtime);
        defer endpoint.close();
        try e.expectError(error.WouldBlock, tx.open(a, io, tmp.dir, "home", config));
        var peer: Peer = undefined;
        {
            const stream = try listener.connect(io, store.directory.dir, runtime);
            var caller = client.Client.init(a, io, stream, scope, access.client);
            const thread = try peer.start(&core, &endpoint, access);
            defer thread.join();
            defer caller.close();
            try caller.handshake(endpoint.owner, false);
            try e.expectEqualDeep(store.life, caller.life);
            addr = try caller.stage("payload over a private Unix socket");
            q.reply = addr;
            writes[0].address = addr;
            stored = try caller.call(.{ .commit = q });
            try e.expectEqualStrings("RTO1", stored.?[0..4]);
            const raw = try tx.wire.encode(a, .{ .commit = q });
            defer a.free(raw);
            const resolved = try caller.call(.{ .resolve = .{ .scope = scope, .client = access.client, .serial = 1, .digest = tx.wire.digest(raw) } });
            defer a.free(resolved);
            try e.expectEqualSlices(u8, stored.?, resolved);
            const read = try caller.call(.{ .read_at = .{ .scope = scope, .generation = 1, .keys = &.{"head"}, .credit = 1024 } });
            defer a.free(read);
            const local = try store.readAt(access, .{ .scope = scope, .generation = 1, .keys = &.{"head"}, .credit = 1024 });
            defer local.deinit(a);
            const bytes = try local.encode(a);
            defer a.free(bytes);
            try e.expectEqualSlices(u8, bytes, read);
            try caller.bye();
        }
        if (peer.failure) |err| return err;
    }
    var reopened = try tx.open(a, io, tmp.dir, "home", config);
    defer reopened.close();
    const replay = try reopened.commit(access, q);
    defer replay.deinit(a);
    try e.expect(replay.replayed);
    try e.expectEqualSlices(u8, stored.?, replay.bytes);
    try e.expectEqual(1, (try reopened.describe(access, .{ .scope = scope })).generation);
}

const Parked = struct {
    caller: *client.Client,
    result: ?anyerror = null,
    done: std.Io.Event = .unset,

    fn wait(self: *Parked) void {
        defer self.done.set(io);
        const response = self.caller.call(.{ .watch = .{ .scope = scope, .life = self.caller.life, .after = 0, .credit = 17 } }) catch |err| {
            self.result = err;
            return;
        };
        a.free(response);
    }
};

test "transaction service resuming a parked watch releases the old session credit" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.dir.realPath(io, &path)];
    try tx.create(a, io, tmp.dir, "home", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "home", config);
    defer store.close();
    var core = try server.Core.init(&store, "local", &.{access.client});
    defer core.deinit();
    var endpoint = try listener.Listener.bind(io, store.directory.dir, runtime);
    defer endpoint.close();
    var old_peer: Peer = undefined;
    var new_peer: Peer = undefined;
    var first = client.Client.init(a, io, try listener.connect(io, store.directory.dir, runtime), scope, access.client);
    defer first.close();
    const old_thread = try old_peer.start(&core, &endpoint, access);
    defer old_thread.join();
    defer store.stop();
    try first.handshake(endpoint.owner, false);
    var parked: Parked = .{ .caller = &first };
    const watcher = try std.Thread.spawn(.{}, Parked.wait, .{&parked});
    var joined = false;
    defer if (!joined) {
        store.stop();
        watcher.join();
    };
    const limit = deadline();
    while (store.changed.state.load(.acquire).waiters == 0) try pollPause(limit);
    const pressure = core.pressure();
    try e.expectEqual(1, pressure.connections);
    try e.expectEqual(0, pressure.handshakes);
    try e.expectEqual(1, pressure.watching);
    try e.expectEqual(0, pressure.replying);
    try e.expect(!pressure.busy and !pressure.fenced);
    try e.expectEqual(@as(?u64, null), pressure.turn_age_ns);
    try e.expectEqual(1, pressure.queue.control.requests);
    try e.expectEqual(0, pressure.queue.control.storage);
    try e.expectEqual(0, pressure.queue.reserved);
    try e.expectEqual(0, pressure.queue.queued);
    try e.expectEqual(1, pressure.queue.in_flight);
    try e.expectEqual(0, pressure.queue.runnable_principals);
    const stream = try listener.connect(io, store.directory.dir, runtime);
    var second = client.Client.init(a, io, stream, scope, access.client);
    const replacement = try new_peer.start(&core, &endpoint, access);
    defer replacement.join();
    defer second.close();
    try second.handshake(endpoint.owner, true);
    try parked.done.waitTimeout(io, test_timeout);
    watcher.join();
    joined = true;
    try e.expect((parked.result orelse return error.ExpectedFailure) == error.OutcomeUnknown);
    try e.expectEqual(0, (try store.describe(access, .{ .scope = scope })).generation);
    try second.bye();
}

const contender_count = 32;
const Contender = struct {
    caller: client.Client,
    client_id: t.Id,
    gate: *std.Io.Event,
    outcome: ?[]u8 = null,
    won: bool = false,
    staged: t.Hash = undefined,
    failure: ?anyerror = null,

    fn send(self: *Contender) !void {
        self.gate.waitUncancelable(io);
        const hash = try self.caller.stage(&self.client_id);
        self.staged = hash;
        const q = t.Commit{
            .scope = scope,
            .epoch = config.epoch,
            .client = self.client_id,
            .serial = 1,
            .reply = hash,
            .expected = &.{.{ .key = &self.client_id, .generation = 0 }},
            .writes = &.{.{ .key = &self.client_id, .address = hash }},
            .facts = &.{.{ .stream = &self.client_id, .sequence = 1, .kind = 1, .schema = 1, .payload = hash }},
        };
        self.outcome = try self.caller.call(.{ .commit = q });
        var race = q;
        race.serial = 2;
        race.expected = &.{.{ .key = "public/head", .generation = 0 }};
        race.writes = &.{.{ .key = "public/head", .address = hash }};
        race.facts = &.{};
        if (self.caller.call(.{ .commit = race })) |result| {
            defer a.free(result);
            self.won = true;
        } else |err| switch (err) {
            error.CompareFailed => {},
            else => return err,
        }
        // A refusal consumes only its transport number. The same canonical
        // earlier client serial must still return its exact saved outcome.
        const replay = try self.caller.call(.{ .commit = q });
        defer a.free(replay);
        try e.expectEqualSlices(u8, self.outcome.?, replay);
        try self.caller.bye();
    }
    fn run(self: *Contender) void {
        defer self.caller.close();
        self.send() catch |err| {
            self.failure = err;
        };
    }
};

test "transaction service 32 client IDs share a writer and only one publishes a contested head" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.dir.realPath(io, &path)];
    try tx.create(a, io, tmp.dir, "home", config, &.{});
    var ids: [contender_count]t.Id = undefined;
    for (&ids, 0..) |*id, i| id.* = @splat(@as(u8, @intCast(i + 1)));
    const peers = try a.alloc(Peer, ids.len);
    defer a.free(peers);
    const callers = try a.alloc(Contender, ids.len);
    defer a.free(callers);
    var server_threads: [contender_count]std.Thread = undefined;
    var client_threads: [contender_count]std.Thread = undefined;
    var n: usize = 0;
    var m: usize = 0;
    defer for (callers[0..n]) |c| if (c.outcome) |r| {
        a.free(r);
    };
    {
        var store = try tx.open(a, io, tmp.dir, "home", config);
        defer store.close();
        var core = try server.Core.init(&store, "local", &ids);
        defer core.deinit();
        var endpoint = try listener.Listener.bind(io, store.directory.dir, runtime);
        defer endpoint.close();
        var gate: std.Io.Event = .unset;
        {
            defer {
                gate.set(io);
                for (client_threads[0..m]) |thread| thread.join();
                for (callers[m..n]) |*c| c.caller.close();
                for (server_threads[0..n]) |thread| thread.join();
            }
            for (ids, 0..) |id, i| {
                var principal = access;
                principal.client = id;
                const stream = try listener.connect(io, store.directory.dir, runtime);
                server_threads[i] = peers[i].start(&core, &endpoint, principal) catch |err| {
                    stream.close(io);
                    return err;
                };
                callers[i] = .{ .caller = client.Client.init(a, io, stream, scope, id), .client_id = id, .gate = &gate };
                n += 1;
                try callers[i].caller.handshake(endpoint.owner, false);
                client_threads[i] = try std.Thread.spawn(.{}, Contender.run, .{&callers[i]});
                m += 1;
            }
        }
        for (peers) |peer| if (peer.failure) |err| return err;
        for (callers) |c| if (c.failure) |err| return err;
        try e.expectEqual(@as(usize, 0), core.registry.online);
        const pressure = core.pressure();
        try expectDrained(pressure);
        try e.expect(pressure.queue.metrics.granted_turns >= ids.len * 6);
    }
    var reopened = try tx.open(a, io, tmp.dir, "home", config);
    defer reopened.close();
    try e.expectEqual(ids.len + 1, (try reopened.describe(access, .{ .scope = scope })).generation);
    var generations: [contender_count + 2]bool = @splat(false);
    var winner: ?t.Hash = null;
    for (callers) |c| {
        if (c.won) {
            try e.expect(winner == null);
            winner = c.staged;
        }
        var principal = access;
        principal.client = c.client_id;
        const bytes = c.outcome.?;
        const saved = (try reopened.resolve(principal, .{ .scope = scope, .client = c.client_id, .serial = 1, .digest = bytes[76..108].* })).?;
        defer saved.deinit(a);
        try e.expectEqualSlices(u8, bytes, saved.bytes);
        try e.expect(!generations[saved.generation]);
        generations[saved.generation] = true;
        try e.expectEqual(1, (try reopened.frontier(access, &c.client_id)).sequence);
    }
    try e.expect(winner != null);
    const page = try reopened.readAt(access, .{ .scope = scope, .keys = &.{"public/head"}, .credit = 512, .generation = ids.len + 1 });
    defer page.deinit(a);
    try e.expectEqualDeep(winner, page.entries[0].value.address);
}

const CommitBarrier = struct {
    entered: std.Io.Event = .unset,
    release: std.Io.Event = .unset,

    fn visit(ctx: *anyopaque, step: @import("storage/transaction_slots.zig").Step) !void {
        const self: *CommitBarrier = @ptrCast(@alignCast(ctx));
        if (step != .file_sync or self.entered.isSet()) return;
        self.entered.set(io);
        // Keep a test of incorrect pressure locking bounded even if the
        // sampling thread cannot signal release while this mutex is held.
        try self.release.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } });
    }
};

const CommitJob = struct {
    caller: *client.Client,
    reply: t.Hash,
    generation: ?u64 = null,
    failure: ?anyerror = null,
    done: std.Io.Event = .unset,

    fn commit(self: *CommitJob) !void {
        const result = try self.caller.call(.{ .commit = .{
            .scope = scope,
            .client = self.caller.client_id,
            .epoch = config.epoch,
            .serial = 1,
            .reply = self.reply,
        } });
        defer a.free(result);
        try e.expect(result.len >= 120);
        try e.expectEqualStrings("RTO1", result[0..4]);
        self.generation = std.mem.readInt(u64, result[108..116], .little);
        try self.caller.bye();
    }

    fn run(self: *CommitJob) void {
        defer self.done.set(io);
        self.commit() catch |err| {
            self.failure = err;
        };
    }
};

test "transaction service pressure observes queued work while a commit holds the store mutex" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.dir.realPath(io, &path)];
    try tx.create(a, io, tmp.dir, "home", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "home", config);
    defer store.close();
    const ids = [_]t.Id{ access.client, @splat(6) };
    var core = try server.Core.init(&store, "local", &ids);
    defer core.deinit();
    var endpoint = try listener.Listener.bind(io, store.directory.dir, runtime);
    defer endpoint.close();

    var barrier: CommitBarrier = .{};
    var peers: [ids.len]Peer = undefined;
    var callers: [ids.len]client.Client = undefined;
    var jobs: [ids.len]CommitJob = undefined;
    var peer_threads: [ids.len]std.Thread = undefined;
    var job_threads: [ids.len]std.Thread = undefined;
    var cancel_sockets: [ids.len]std.Io.net.Stream = undefined;
    var peer_count: usize = 0;
    var job_count: usize = 0;
    var cancel_count: usize = 0;
    defer {
        barrier.release.set(io);
        // These are unique descriptors owned by this thread, even if a
        // concurrent Client closes its original descriptor on a failure.
        for (cancel_sockets[0..cancel_count]) |stream| {
            stream.shutdown(io, .both) catch {};
            stream.close(io);
        }
        for (job_threads[0..job_count]) |thread| thread.join();
        for (callers[0..peer_count]) |*caller| caller.close();
        for (peer_threads[0..peer_count]) |thread| thread.join();
        store.hook = null;
    }
    for (ids, 0..) |id, i| {
        var principal = access;
        principal.client = id;
        const stream = try listener.connect(io, store.directory.dir, runtime);
        peer_threads[i] = peers[i].start(&core, &endpoint, principal) catch |err| {
            stream.close(io);
            return err;
        };
        callers[i] = client.Client.init(a, io, stream, scope, id);
        peer_count += 1;
        var cancel_socket = stream;
        cancel_socket.socket.handle = std.c.fcntl(stream.socket.handle, std.c.F.DUPFD_CLOEXEC, @as(c_int, 0));
        if (cancel_socket.socket.handle < 0) return error.SocketDuplicateFailed;
        cancel_sockets[cancel_count] = cancel_socket;
        cancel_count += 1;
        try callers[i].handshake(endpoint.owner, false);
        jobs[i] = .{ .caller = &callers[i], .reply = try callers[i].stage(&id) };
    }

    store.hook = .{ .context = &barrier, .visit = CommitBarrier.visit };
    job_threads[0] = try std.Thread.spawn(.{}, CommitJob.run, .{&jobs[0]});
    job_count += 1;
    try barrier.entered.waitTimeout(io, test_timeout);
    const first = core.pressure();
    try e.expect(first.busy and !first.fenced);
    const first_age = first.turn_age_ns orelse return error.ExpectedTurnAge;
    try e.expectEqual(1, first.queue.in_flight);

    job_threads[1] = try std.Thread.spawn(.{}, CommitJob.run, .{&jobs[1]});
    job_count += 1;
    const queue_limit = deadline();
    var parked = core.pressure();
    while (parked.queue.queued == 0) {
        try pollPause(queue_limit);
        parked = core.pressure();
    }
    try e.expectEqual(2, parked.connections);
    try e.expectEqual(0, parked.handshakes);
    try e.expectEqual(0, parked.watching);
    try e.expectEqual(0, parked.replying);
    try e.expect(parked.busy and !parked.fenced and !parked.queue.closing);
    try e.expect((parked.turn_age_ns orelse return error.ExpectedTurnAge) >= first_age);
    try e.expectEqual(0, parked.queue.reserved);
    try e.expectEqual(1, parked.queue.queued);
    try e.expectEqual(1, parked.queue.in_flight);
    try e.expectEqual(1, parked.queue.runnable_principals);
    try e.expectEqual(2, parked.queue.control.requests);
    try e.expect(parked.queue.control.payload > 0 and parked.queue.control.storage >= 2 * t.max_request);
    try e.expect(parked.queue.max_current_head_wait_turns <= parked.queue.head_wait_bound);

    barrier.release.set(io);
    for (&jobs, 1..) |*job, generation| {
        try job.done.waitTimeout(io, test_timeout);
        if (job.failure) |err| return err;
        try e.expectEqual(@as(?u64, generation), job.generation);
    }
    const drained_limit = deadline();
    while (core.pressure().connections != 0) try pollPause(drained_limit);
    try expectDrained(core.pressure());
    // Captured snapshots contain values even after the underlying queue drains.
    try e.expectEqual(2, parked.queue.control.requests);
}

test "transaction space single-owner allowance retains recovery and refuses unmetered session files" {
    const unit: tx.space.Cost = .{ .allocation_bytes = 4096, .files = 1, .directories = 1 };
    const grant: tx.space.Allowance = .{
        .scope = scope,
        .epoch = config.epoch,
        .allocation_unit = 4096,
        .floors = .{ .recovery = unit, .grant = unit, .intent = unit, .part = unit, .pin = unit },
        .remaining = try unit.multiply(2),
    };
    var host = grant;
    var cfg = config;
    host.floors.grant.files = 0;
    try e.expectError(error.InvalidConfig, host.provider());
    host = grant;
    cfg.space = try host.provider();
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "limited", cfg, &.{});
    host.scope.tenant_id[0] ^= 1;
    try e.expectError(error.NoSpaceLeft, tx.open(a, io, tmp.dir, "limited", cfg));
    try e.expect(!host.attached);
    host.scope = scope;
    {
        var store = try tx.open(a, io, tmp.dir, "limited", cfg);
        defer store.close();
        try e.expectError(error.UnsupportedProfile, server.Core.init(&store, "local", &.{access.client}));
        try e.expectEqual(grant.remaining, host.remaining);
        _ = try store.stage(access, "one allocation unit");
        try e.expectEqual(unit, host.remaining);
        try e.expectError(error.NoSpaceLeft, store.stage(access, "would spend recovery reserve"));
        try e.expectEqual(unit, host.remaining);
        try e.expectError(error.InvalidConfig, host.provider());
    }
    try e.expectError(error.NoSpaceLeft, tx.open(a, io, tmp.dir, "limited", cfg));
    var second = grant;
    second.remaining = unit;
    cfg.space = try second.provider();
    var reopened = try tx.open(a, io, tmp.dir, "limited", cfg);
    defer reopened.close();
    try e.expectError(error.NoSpaceLeft, reopened.stage(access, "still full"));
    try e.expectEqual(0, reopened.head.generation);
}
