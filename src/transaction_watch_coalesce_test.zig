//! RU-06 native qualification over one real store and a private Unix listener.
const std = @import("std");
const tx = @import("storage/transaction_commit.zig");
const t = tx.types;
const server = @import("server/core.zig");
const listener = @import("server/listener.zig");
const client = @import("server/client.zig");
const e = std.testing;
const a = e.allocator;
const io = e.io;

const burst = 1_000;
const scope: t.Scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(4), .max_replies = burst + 2 };
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .authority = config.authority, .client = @splat(5), .read = true, .write = true };
const key = "qualified/head";
const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } };

const Peer = struct {
    core: *server.Core,
    stream: std.Io.net.Stream,
    done: std.Io.Event = .unset,
    failure: ?anyerror = null,

    fn serve(self: *Peer) void {
        defer self.done.set(io);
        defer self.stream.close(io);
        self.core.serve(self.stream, access) catch |err| {
            self.failure = err;
        };
    }

    fn start(self: *Peer, core: *server.Core, endpoint: *listener.Listener) !std.Thread {
        self.* = .{ .core = core, .stream = try endpoint.accept() };
        errdefer self.stream.close(io);
        return std.Thread.spawn(.{}, serve, .{self});
    }
};

fn commit(store: *tx.Store, serial: u64, previous: ?t.Hash) !t.Hash {
    var payload: [8]u8 = undefined;
    std.mem.writeInt(u64, &payload, serial, .little);
    const hash = try store.stage(access, &payload);
    const result = try store.commit(access, .{
        .scope = scope,
        .client = access.client,
        .epoch = config.epoch,
        .serial = serial,
        .expected = &.{.{ .key = key, .generation = serial - 1, .address = previous }},
        .writes = &.{.{ .key = key, .address = hash }},
        .reply = hash,
    });
    defer result.deinit(a);
    try e.expect(!result.replayed);
    try e.expectEqual(serial, result.generation);
    return hash;
}

const Observer = struct {
    target: union(enum) { embedded: *tx.Store, served: *client.Client },
    query: t.Watch,
    done: std.Io.Event = .unset,
    finished: std.Io.Clock.Timestamp = undefined,
    event: anyerror!tx.Event = error.NotStarted,

    fn run(self: *Observer) void {
        self.event = self.observe();
        self.finished = .now(io, .awake);
        self.done.set(io);
    }

    fn observe(self: *Observer) !tx.Event {
        switch (self.target) {
            .embedded => |store| return store.watch(access, self.query),
            .served => |caller| {
                const bytes = try caller.call(.{ .watch = self.query });
                defer a.free(bytes);
                try e.expectEqual(@as(usize, 17), bytes.len);
                const generation = std.mem.readInt(u64, bytes[9..17], .little);
                return switch (bytes[8]) {
                    1 => .{ .advanced = generation },
                    2 => .{ .refresh = generation },
                    3 => .closed,
                    else => error.InvalidWatchEvent,
                };
            },
        }
    }
};

fn awaitRegistration(store: *const tx.Store, count: usize) !void {
    const start: std.Io.Clock.Timestamp = .now(io, .awake);
    while (store.changed.state.load(.acquire).waiters < count) {
        if (start.durationTo(.now(io, .awake)).raw.nanoseconds >= std.time.ns_per_s * 10)
            return error.WatchRegistrationTimedOut;
        try std.Io.sleep(io, .fromMilliseconds(1), .awake);
    }
}

fn disconnectWatch(store: *tx.Store, caller: *client.Client, after: u64) !void {
    const confirmed = caller.seen;
    var cancellation = caller.stream.?;
    const fd = std.c.fcntl(cancellation.socket.handle, std.c.F.DUPFD_CLOEXEC, @as(c_int, 0));
    if (fd < 0) return error.SocketDuplicateFailed;
    cancellation.socket.handle = fd;
    defer cancellation.close(io);
    var observer: Observer = .{
        .target = .{ .served = caller },
        .query = .{ .scope = scope, .life = caller.life, .after = after, .interests = &.{key}, .credit = 17 },
    };
    const thread = try std.Thread.spawn(.{}, Observer.run, .{&observer});
    defer thread.join();
    errdefer cancellation.shutdown(io, .both) catch {};

    try awaitRegistration(store, 1);
    try cancellation.shutdown(io, .both);
    try observer.done.waitTimeout(io, timeout);
    try e.expectError(error.OutcomeUnknown, observer.event);
    try e.expectEqual(confirmed, caller.seen);
    try e.expectEqual(.fenced, caller.state);
}

fn expectUnavailableBoth(store: *tx.Store, caller: *client.Client, generation: u64) !void {
    const query: t.ReadAt = .{ .scope = scope, .generation = generation, .keys = &.{key}, .credit = 512 };
    try e.expectError(error.GenerationUnavailable, store.readAt(access, query));
    try e.expectError(error.GenerationUnavailable, caller.call(.{ .read_at = query }));
}

fn expectExpiredBoth(store: *tx.Store, caller: *client.Client, generation: u64) !void {
    const query: t.ReadAt = .{ .scope = scope, .generation = generation, .keys = &.{key}, .credit = 512 };
    try e.expectError(error.GenerationExpired, store.readAt(access, query));
    try e.expectError(error.GenerationExpired, caller.call(.{ .read_at = query }));
    var denied = access;
    denied.read = false;
    try e.expectError(error.AccessDenied, store.readAt(denied, query));
}

fn pageBoth(store: *tx.Store, caller: *client.Client, query: t.ReadAt) !tx.Page {
    const local = try store.readAt(access, query);
    errdefer local.deinit(a);
    try e.expectEqual(query.generation, local.generation);
    const expected = try local.encode(a);
    defer a.free(expected);
    const served = try caller.call(.{ .read_at = query });
    defer a.free(served);
    try e.expectEqualSlices(u8, expected, served);
    return local;
}

fn readAtBoth(store: *tx.Store, caller: *client.Client, generation: u64, hash: t.Hash) !void {
    const local = try pageBoth(store, caller, .{ .scope = scope, .generation = generation, .keys = &.{key}, .credit = 512 });
    defer local.deinit(a);
    try e.expectEqual(null, local.next);
    try e.expectEqual(@as(usize, 1), local.entries.len);
    try e.expectEqualStrings(key, local.entries[0].key);
    try e.expectEqual(generation, local.entries[0].value.generation);
    try e.expectEqual(@as(?t.Hash, hash), local.entries[0].value.address);
}

fn watchBoth(store: *tx.Store, caller: *client.Client, life: t.Id, after: u64, match: tx.Event, previous: ?t.Hash) !?t.Hash {
    const query: t.Watch = .{ .scope = scope, .life = life, .after = after, .interests = &.{key}, .credit = 17 };
    var direct: Observer = .{ .target = .{ .embedded = store }, .query = query };
    var served: Observer = .{ .target = .{ .served = caller }, .query = query };
    var start: std.Io.Clock.Timestamp = .now(io, .awake);
    const direct_thread = try std.Thread.spawn(.{}, Observer.run, .{&direct});
    defer direct_thread.join();
    errdefer store.stop();
    const served_thread = try std.Thread.spawn(.{}, Observer.run, .{&served});
    defer served_thread.join();
    errdefer store.stop();

    const next = if (previous) |hash| new_commit: {
        // Both views have registered and sampled the current cut. The next
        // publication must wake them even if the request threads have parked.
        try awaitRegistration(store, 2);
        start = .now(io, .awake);
        break :new_commit try commit(store, after + 1, hash);
    } else null;

    try direct.done.waitTimeout(io, timeout);
    try served.done.waitTimeout(io, timeout);
    try e.expectEqualDeep(match, try direct.event);
    try e.expectEqualDeep(match, try served.event);
    if (std.c.getenv("RURAL_WATCH_TIMINGS") != null) {
        std.debug.print("\nRU-06 {s} after {d} (ns, embedded / served): {d} / {d}\n", .{
            @tagName(match), after, start.durationTo(direct.finished).raw.nanoseconds, start.durationTo(served.finished).raw.nanoseconds,
        });
    }
    return next;
}

test "transaction watch coalesces one thousand durable commits and refreshes after restart" {
    try coalesce(0);
}

test "transaction watch refreshes across a real rolling retention gap and restart" {
    try coalesce(2);
}

fn coalesce(window: u64) !void {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var initial = config;
    initial.public_window = window;
    try tx.create(a, io, tmp.dir, "home", initial, &.{});

    var old_life: t.Id = undefined;
    var penultimate: t.Hash = undefined;
    var last: t.Hash = undefined;
    var next: t.Hash = undefined;
    for ([_]bool{ false, true }) |restart| {
        var store = try tx.open(a, io, tmp.dir, "home", if (restart) config else initial);
        defer store.close();
        var core = try server.Core.init(&store, "local", &.{access.client});
        defer core.deinit();
        // Use the per-user runtime so long scratch paths fit Unix sockets.
        var endpoint = try listener.Listener.bind(io, store.directory.dir, null);
        defer endpoint.close();

        const stream = try listener.connect(io, store.directory.dir, null);
        var caller = client.Client.init(a, io, stream, scope, access.client);
        var peer: Peer = undefined;
        var thread: ?std.Thread = null;
        defer {
            caller.close();
            store.stop();
            if (thread) |running| running.join();
        }
        thread = try peer.start(&core, &endpoint);
        try caller.handshake(endpoint.owner, restart);
        try e.expectEqual(store.life, caller.life);
        try e.expectEqual(window, caller.public_window);
        const require_window = t.Describe{ .scope = scope, .required = &.{&t.windowFeature(2)} };
        if (window == 0) {
            try e.expectError(error.FeatureUnsupported, caller.call(.{ .describe = require_window }));
        } else {
            try e.expectEqual(window, (try store.describe(access, require_window)).public_window);
            a.free(try caller.call(.{ .describe = require_window }));
        }

        if (!restart) {
            old_life = caller.life;
            try e.expectEqual(@as(u64, 0), caller.opening_generation);
            var prior: ?t.Hash = null;
            // Each serial goes through the durable publish barrier. Neither
            // client issues a watch until all 1,000 calls have returned.
            for (1..burst + 1) |serial| {
                prior = try commit(&store, serial, prior);
                if (serial == burst - 1) penultimate = prior.?;
            }
            last = prior.?;
            if (window == 0) {
                _ = try watchBoth(&store, &caller, old_life, 0, .{ .advanced = burst }, null);
            } else {
                _ = try watchBoth(&store, &caller, old_life, 0, .{ .refresh = burst }, null);
                _ = try watchBoth(&store, &caller, old_life, burst - 2, .{ .refresh = burst }, null);
                _ = try watchBoth(&store, &caller, old_life, burst - 1, .{ .advanced = burst }, null);
                try expectExpiredBoth(&store, &caller, burst - 2);
            }
            try readAtBoth(&store, &caller, burst, last);
            try readAtBoth(&store, &caller, burst - 1, penultimate);

            // Lose a registered Watch with no confirmed answer. Publish
            // the next generation while its client is disconnected.
            try disconnectWatch(&store, &caller, burst);
            try peer.done.waitTimeout(io, timeout);
            try e.expectEqual(0, store.changed.state.load(.acquire).waiters);
            next = try commit(&store, burst + 1, last);
        } else {
            try e.expectEqual(@as(u64, burst + 1), caller.opening_generation);
            try e.expect(!std.meta.eql(old_life, caller.life));
            // An unchanged durable generation still needs a refresh when
            // the caller presents the token from the previous store life.
            _ = try watchBoth(&store, &caller, old_life, burst + 1, .{ .refresh = burst + 1 }, null);
            _ = try watchBoth(&store, &caller, old_life, burst, .{ .refresh = burst + 1 }, null);
            _ = try watchBoth(&store, &caller, caller.life, burst, .{ .advanced = burst + 1 }, null);
            if (window != 0) {
                _ = try watchBoth(&store, &caller, caller.life, burst - 1, .{ .refresh = burst + 1 }, null);
                try expectExpiredBoth(&store, &caller, burst - 1);
            }
            try readAtBoth(&store, &caller, burst + 1, next);
            try readAtBoth(&store, &caller, burst, last);

            // A cursor beyond the selected durable cut must refresh, and
            // an exact read of that generation must return a typed refusal.
            try expectUnavailableBoth(&store, &caller, burst + 2);
            _ = try watchBoth(&store, &caller, caller.life, burst + 2, .{ .refresh = burst + 1 }, null);
            const final = (try watchBoth(&store, &caller, caller.life, burst + 1, .{ .advanced = burst + 2 }, next)).?;
            if (window != 0) try expectExpiredBoth(&store, &caller, burst);
            try readAtBoth(&store, &caller, burst + 2, final);
            try caller.bye();
        }
        try peer.done.waitTimeout(io, timeout);
        thread.?.join();
        thread = null;
        if (peer.failure) |err| return err;
    }
}

test "transaction watch coalesces paged exact read across publication" {
    try paged(0);
    try paged(1);
}

fn paged(window: u64) !void {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var initial = config;
    initial.public_window = window;
    try tx.create(a, io, tmp.dir, "home", initial, &.{});
    var store = try tx.open(a, io, tmp.dir, "home", config);
    defer store.close();
    var core = try server.Core.init(&store, "local", &.{access.client});
    defer core.deinit();
    var endpoint = try listener.Listener.bind(io, store.directory.dir, null);
    defer endpoint.close();
    const stream = try listener.connect(io, store.directory.dir, null);
    var caller = client.Client.init(a, io, stream, scope, access.client);
    var peer: Peer = undefined;
    var thread: ?std.Thread = null;
    defer {
        caller.close();
        store.stop();
        if (thread) |running| running.join();
    }
    thread = try peer.start(&core, &endpoint);
    try caller.handshake(endpoint.owner, false);

    const old = try store.stage(access, "original value");
    const inserted = try store.stage(access, "inserted value");
    var request: t.Commit = .{
        .scope = scope,
        .client = access.client,
        .epoch = config.epoch,
        .serial = 1,
        .expected = &.{
            .{ .key = "page/a", .generation = 0 },
            .{ .key = "page/c", .generation = 0 },
        },
        .writes = &.{
            .{ .key = "page/a", .address = old },
            .{ .key = "page/c", .address = old },
        },
        .reply = old,
    };
    const original = try store.commit(access, request);
    defer original.deinit(a);
    var query: t.ReadAt = .{ .scope = scope, .generation = original.generation, .prefix = "page/", .credit = 84 };
    const first = try pageBoth(&store, &caller, query);
    defer first.deinit(a);
    try e.expectEqual(1, first.entries.len);
    try e.expectEqualStrings("page/a", first.entries[0].key);
    try e.expectEqual(@as(?t.Hash, old), first.entries[0].value.address);
    try e.expectEqualStrings("page/a", first.next orelse return error.ExpectedContinuation);

    // Insert between the cursor and the remaining row, then delete that
    // remaining row from the latest cut. The old cursor must see neither.
    request.serial = 2;
    request.expected = &.{
        .{ .key = "page/b", .generation = 0 },
        .{ .key = "page/c", .generation = original.generation, .address = old },
    };
    request.writes = &.{
        .{ .key = "page/b", .address = inserted },
        .{ .key = "page/c", .address = null },
    };
    request.reply = inserted;
    const published = try store.commit(access, request);
    defer published.deinit(a);
    try e.expectEqual(original.generation + 1, published.generation);

    query.cursor = first.next;
    if (window == 0) {
        const tail = try pageBoth(&store, &caller, query);
        defer tail.deinit(a);
        try e.expectEqual(null, tail.next);
        try e.expectEqual(1, tail.entries.len);
        try e.expectEqualStrings("page/c", tail.entries[0].key);
        try e.expectEqual(original.generation, tail.entries[0].value.generation);
        try e.expectEqual(@as(?t.Hash, old), tail.entries[0].value.address);
    } else {
        try e.expectError(error.GenerationExpired, store.readAt(access, query));
        try e.expectError(error.GenerationExpired, caller.call(.{ .read_at = query }));
    }

    query.generation = published.generation;
    query.credit = 512;
    const current = try pageBoth(&store, &caller, query);
    defer current.deinit(a);
    try e.expectEqual(null, current.next);
    try e.expectEqual(2, current.entries.len);
    try e.expectEqualStrings("page/b", current.entries[0].key);
    try e.expectEqual(@as(?t.Hash, inserted), current.entries[0].value.address);
    try e.expectEqualStrings("page/c", current.entries[1].key);
    try e.expectEqual(published.generation, current.entries[1].value.generation);
    try e.expectEqual(null, current.entries[1].value.address);

    try caller.bye();
    thread.?.join();
    thread = null;
    if (peer.failure) |err| return err;
}

test "transaction watch public expiry never releases the underlying recovery dependency" {
    const arena = @import("storage/arena.zig");
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var initial = config;
    initial.public_window = 1;
    try tx.create(a, io, tmp.dir, "home", initial, &.{});
    {
        var store = try tx.open(a, io, tmp.dir, "home", initial);
        defer store.close();
        const first = try commit(&store, 1, null);
        const second = try commit(&store, 2, first);
        try e.expectError(error.GenerationExpired, store.readAt(access, .{ .scope = scope, .generation = 1, .keys = &.{key}, .credit = 512 }));
        try e.expectEqualDeep(tx.Event{ .refresh = 2 }, try store.watch(access, .{ .scope = scope, .life = store.life, .after = 1, .credit = 17 }));
        const page = try store.readAt(access, .{ .scope = scope, .generation = 2, .keys = &.{key}, .credit = 512 });
        defer page.deinit(a);
        try e.expectEqual(second, page.entries[0].value.address.?);
    }
    var wrong = config;
    wrong.public_window = 0;
    try e.expectError(error.ConfigurationMismatch, tx.open(a, io, tmp.dir, "home", wrong));
    {
        var store = try tx.open(a, io, tmp.dir, "home", config);
        defer store.close();
        try e.expectEqual(@as(u64, 1), store.public_window);
        var payload: [8]u8 = undefined;
        std.mem.writeInt(u64, &payload, 1, .little);
        const first = arena.blake3Multihash(&payload);
        const hex = arena.hexName(first);
        const path = hex[4..6].* ++ "/".* ++ hex;
        try store.directory.data.dir.deleteFile(io, &path);
    }
    try e.expectError(error.Corrupt, tx.open(a, io, tmp.dir, "home", config));
}
