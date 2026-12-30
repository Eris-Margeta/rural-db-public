//! RU-05 sessions over the actual private address and Format-2 writer.
const std = @import("std");
const e = std.testing;
const a = e.allocator;
const io = e.io;
const Host = @import("server/legacy_host.zig").Host;
const listener = @import("server/listener.zig");
const client = @import("server/legacy_client.zig");
const Client = client.Client;
const native = @import("grove_abi.zig").test_api;

const Service = struct {
    host: *Host,
    stream: std.Io.net.Stream,
    failure: ?anyerror = null,
    thread: ?std.Thread = null,

    fn run(s: *Service) void {
        s.host.serve(s.stream) catch |err| {
            s.failure = err;
        };
    }

    fn start(s: *Service, host: *Host, dir: std.Io.Dir, runtime: []const u8, caller: *Client) !void {
        const stream = try listener.connect(io, dir, runtime);
        var transferred = false;
        errdefer if (!transferred) stream.close(io);
        s.* = .{ .host = host, .stream = try host.address.accept() };
        s.thread = std.Thread.spawn(.{}, run, .{s}) catch |err| {
            s.stream.close(io);
            return err;
        };
        transferred = true;
        errdefer s.join();
        try caller.attach(stream);
    }

    fn join(s: *Service) void {
        if (s.thread) |thread| thread.join();
        s.thread = null;
    }
};

fn check(c: *Client, op: client.Operation, request: []const u8, want: []const u8) !void {
    var reply = try c.call(op, request);
    defer reply.deinit();
    try e.expectEqual(0, reply.code());
    try e.expectEqualStrings(want, reply.result());
}
const local = "\x05\x00\x00\x00local";
const first = "\x01\x00\x00\x00\x00\x00\x00\x00";
const second = "\x02\x00\x00\x00\x00\x00\x00\x00";
const record_bytes = local ++ "\x01\x00\x00\x00t\x14\x00\x00\x002026-12-25T00:00:00Z\x02\x00\x00\x00{}";

test "transaction legacy host preserves native data and resumes after restart before the last ack" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.dir.realPath(io, &path)];
    const store = try tmp.dir.createDirPathOpen(io, "store", .{});
    defer store.close(io);
    var buf: [4096]u8 = undefined;
    const location = buf[0..try store.realPath(io, &buf)];
    {
        var handle: ?*native.Handle = null;
        try e.expectEqual(0, native.openV1(location.ptr, location.len, "local", 5, &handle));
        defer native.close(handle.?);
        var record: native.Buffer = .{};
        defer native.free(record);
        try e.expectEqual(0, native.append(handle.?, "local", 5, "t", 1, "2026-12-25T00:00:00Z", 20, "{}", 2, &record));
    }
    var caller: Client = undefined;
    var initialized = false;
    defer if (initialized) caller.deinit();
    var addr: [34]u8 = undefined;
    var life: client.Id = undefined;
    var service: Service = undefined;
    {
        const h = try Host.open(a, io, location, "local", runtime);
        defer h.close();
        try e.expectError(error.StoreOwned, Host.open(a, io, location, "local", runtime));
        caller = try Client.init(a, io, store, h.identity(), @splat(22));
        initialized = true;
        try service.start(h, store, runtime, &caller);
        defer service.join();
        defer caller.disconnect();
        life = h.life;
        try check(&caller, .log_head, local, first);
        try check(&caller, .get_key, "\x01\x00\x00\x00k", &@as([35]u8, @splat(0)));
        var appended = try caller.call(.log_append, record_bytes);
        defer appended.deinit();
        try e.expectEqual(0, appended.code());
        try e.expectEqualSlices(u8, second, appended.result()[4..12]);
        try check(&caller, .log_head, local, second);
        var result = try caller.put("hello");
        defer result.deinit();
        try e.expectEqual(0, result.code());
        addr = result.result()[0..34].*;
        try check(&caller, .arena_has, &addr, "\x01");
        try check(&caller, .barrier, "", "");
    }
    if (service.failure) |err| return err;
    try e.expectEqual(7, caller.slot.seen);
    {
        const h = try Host.open(a, io, location, "local", runtime);
        defer h.close();
        try e.expect(!std.meta.eql(life, h.life));
        try service.start(h, store, runtime, &caller);
        defer service.join();
        defer caller.disconnect();
        try e.expectEqual(6, caller.slot.server_seen);
        try check(&caller, .arena_get, &(addr ++ [_]u8{1} ++ @as([16]u8, @splat(0))), "\x05\x00\x00\x00hello");
        try check(&caller, .log_head, local, second);
        try check(&caller, .bye, "", "");
        try e.expectError(error.Closed, caller.call(.barrier, ""));
    }
    if (service.failure) |err| return err;
}

test "transaction legacy host streams beyond a single credit and drops stale resources on reconnect" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.dir.realPath(io, &path)];
    const store = try tmp.dir.createDirPathOpen(io, "store", .{});
    defer store.close(io);
    var buf: [4096]u8 = undefined;
    const location = buf[0..try store.realPath(io, &buf)];
    const h = try Host.open(a, io, location, "local", runtime);
    defer h.close();
    var caller = try Client.init(a, io, store, h.identity(), @splat(35));
    defer caller.deinit();
    const data = try a.alloc(u8, (2 << 20) + 71);
    defer a.free(data);
    for (data, 0..) |*b, i| b.* = @truncate(i ^ (i >> 11));
    const hash = @import("storage/arena.zig").blake3Multihash(data);
    var service: Service = undefined;
    var old: [8]u8 = undefined;
    {
        try service.start(h, store, runtime, &caller);
        defer service.join();
        defer caller.disconnect();
        var published = try caller.put(data);
        defer published.deinit();
        try e.expectEqual(0, published.code());
        try e.expectEqualSlices(u8, &hash, published.result());
        var value = try caller.call(.arena_get, &(hash ++ [_]u8{1} ++ @as([16]u8, @splat(0))));
        defer value.deinit();
        try e.expectEqual(0, value.code());
        try e.expectEqual(data.len, std.mem.readInt(u32, value.result()[0..4], .little));
        try e.expectEqualSlices(u8, data, value.result()[4..]);
        var acquired = try caller.call(.arena_put_begin, "");
        defer acquired.deinit();
        try e.expectEqual(0, acquired.code());
        old = acquired.result()[0..8].*;
        try check(&caller, .arena_put_chunk, &(old ++ "\x03\x00\x00\x00abc".*), "");
    }
    if (service.failure) |err| return err;
    {
        try service.start(h, store, runtime, &caller);
        defer service.join();
        defer caller.disconnect();
        const before = caller.slot.seen;
        try e.expectError(error.UnknownStream, caller.call(.arena_put_finish, &old));
        try e.expectEqual(before, caller.slot.seen);
        var streams: [8][8]u8 = undefined;
        for (&streams) |*token| {
            var acquired = try caller.call(.arena_put_begin, "");
            defer acquired.deinit();
            try e.expectEqual(0, acquired.code());
            token.* = acquired.result()[0..8].*;
        }
        try e.expectError(error.LimitExceeded, caller.call(.arena_put_begin, ""));
        for (&streams) |*token| try check(&caller, .arena_put_abort, token, "");
        var empty = try caller.call(.map_empty, "");
        defer empty.deinit();
        try e.expectEqual(0, empty.code());
        var fork = try caller.call(.map_fork, empty.result());
        defer fork.deinit();
        try e.expectEqual(0, fork.code());
        var sealed = try caller.call(.map_seal, fork.result());
        defer sealed.deinit();
        try e.expectEqual(0, sealed.code());
        try e.expectEqualSlices(u8, empty.result(), sealed.result());
        try e.expectError(error.UnknownFork, caller.call(.map_drop, fork.result()));
        try check(&caller, .bye, "", "");
    }
    if (service.failure) |err| return err;
    try e.expectEqual(0, h.charged);
}

const transport = @import("server/frame_adapter.zig");
const journal = @import("server/request_journal.zig");
const custody = @import("server/request_recovery.zig").Custody;
const host_api = @import("server/legacy_host.zig");
const arena = @import("storage/arena.zig");

/// Half-close after handing over the request. The server drains it and
/// exits at a message boundary. Discard its answer without reading one byte.
fn lose(c: *Client, s: *Service, op: client.Operation, bytes: []const u8) !void {
    const item = try c.slot.begin(op, bytes, null);
    var buf: [8192]u8 = undefined;
    var socket = c.stream.?.writer(io, &buf);
    try transport.send(&socket.interface, transport.frame.max_message_payload, item.metadata, item.payload);
    try socket.interface.flush();
    try c.stream.?.shutdown(io, .send);
    s.join();
    c.disconnect();
    if (s.failure) |err| return err;
    try e.expect(c.slot.unanswered() != null);
}

const Interval = struct {
    store: client.Id,
    seen: usize = 0,
    fn attest(ctx: *anyopaque, store: client.Id, request: journal.Number, digest: journal.Digest) !custody {
        const self: *Interval = @ptrCast(@alignCast(ctx));
        if (!std.meta.eql(self.store, store) or !std.meta.eql(request.id, @as(client.Id, @splat(75))) or request.number != 1 or
            !std.meta.eql(digest, journal.requestDigest(@intFromEnum(client.Operation.log_append), record_bytes))) return error.BadEvidence;
        self.seen += 1;
        return .continuous;
    }
};

test "transaction legacy host resolves a lost append only with continuous custody across lives" {
    for ([_]bool{ false, true }) |attested| {
        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        var path: [4096]u8 = undefined;
        const runtime = path[0..try tmp.dir.realPath(io, &path)];
        const store = try tmp.dir.createDirPathOpen(io, "store", .{});
        defer store.close(io);
        var buf: [4096]u8 = undefined;
        const location = buf[0..try store.realPath(io, &buf)];
        var interval: Interval = undefined;
        var caller: Client = undefined;
        var initialized = false;
        defer if (initialized) caller.deinit();
        var service: Service = undefined;
        {
            const h = try Host.open(a, io, location, "local", runtime);
            defer h.close();
            interval = .{ .store = h.identity() };
            caller = try Client.init(a, io, store, h.identity(), @splat(75));
            initialized = true;
            try service.start(h, store, runtime, &caller);
            defer service.join();
            defer caller.disconnect();
            try lose(&caller, &service, .log_append, record_bytes);
            try e.expectEqual(0, caller.slot.seen);
        }
        const proof: ?host_api.Custody = if (attested) .{ .context = &interval, .verify = Interval.attest } else null;
        const h = try Host.openWithCustody(a, io, location, "local", runtime, proof);
        defer h.close();
        try service.start(h, store, runtime, &caller);
        defer service.join();
        defer caller.disconnect();
        if (attested) {
            var replay = try caller.retry();
            defer replay.deinit();
            try e.expectEqual(0, replay.code());
            try e.expectEqualSlices(u8, first, replay.result()[4..12]);
            try check(&caller, .log_read, local ++ first ++ first, replay.result());
            try e.expectEqual(1, interval.seen);
        } else {
            try e.expectError(error.RequestInDoubt, caller.retry());
            try e.expectEqual(0, interval.seen);
        }
        try check(&caller, .log_head, local, first);
        try check(&caller, .bye, "", "");
    }
}

test "transaction legacy host lost CAS cannot overwrite an intervening change after restart" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.dir.realPath(io, &path)];
    const store = try tmp.dir.createDirPathOpen(io, "store", .{});
    defer store.close(io);
    var buf: [4096]u8 = undefined;
    const location = buf[0..try store.realPath(io, &buf)];
    const key = "\x01\x00\x00\x00k".*;
    const old = arena.blake3Multihash("initial");
    const newer = arena.blake3Multihash("another");
    const initial = key ++ @as([35]u8, @splat(0)) ++ old;
    const replace = key ++ [_]u8{1} ++ old ++ newer;
    var caller: Client = undefined;
    var initialized = false;
    defer if (initialized) caller.deinit();
    var service: Service = undefined;
    {
        const h = try Host.open(a, io, location, "local", runtime);
        defer h.close();
        caller = try Client.init(a, io, store, h.identity(), @splat(77));
        initialized = true;
        {
            try service.start(h, store, runtime, &caller);
            defer service.join();
            defer caller.disconnect();
            try lose(&caller, &service, .cas, &initial);
        }
        var other = try Client.init(a, io, store, h.identity(), @splat(78));
        defer other.deinit();
        try service.start(h, store, runtime, &other);
        defer service.join();
        defer other.disconnect();
        try check(&other, .get_key, &key, &([_]u8{1} ++ old));
        try check(&other, .cas, &replace, &@as([35]u8, @splat(0)));
        try check(&other, .bye, "", "");
    }
    const h = try Host.open(a, io, location, "local", runtime);
    defer h.close();
    try service.start(h, store, runtime, &caller);
    defer service.join();
    defer caller.disconnect();
    var replay = try caller.retry();
    defer replay.deinit();
    try e.expectEqual(0, replay.code());
    try e.expectEqualSlices(u8, &@as([35]u8, @splat(0)), replay.result());
    try check(&caller, .get_key, &key, &([_]u8{1} ++ newer));
    var later = try caller.call(.cas, &initial);
    defer later.deinit();
    try e.expectEqual(6, later.code());
    try e.expectEqualStrings("CasMismatch", later.reason());
    try e.expectEqualSlices(u8, &([_]u8{1} ++ newer), later.result());
    try check(&caller, .bye, "", "");
}

test "transaction legacy host imports a verified chain, snapshots outside the store and omits private state" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.dir.realPath(io, &path)];
    const store = try tmp.dir.createDirPathOpen(io, "store", .{});
    defer store.close(io);
    var buf: [4096]u8 = undefined;
    const location = buf[0..try store.realPath(io, &buf)];
    const h = try Host.open(a, io, location, "local", runtime);
    defer h.close();
    var c = try Client.init(a, io, store, h.identity(), @splat(27));
    defer c.deinit();
    var service: Service = undefined;
    try service.start(h, store, runtime, &c);
    defer service.join();
    defer c.disconnect();

    const log = @import("storage/receipt_log.zig");
    const at = "2026-12-29T00:00:00Z";
    const remote = "\x06\x00\x00\x00remote";
    const row: log.Receipt = .{
        .kind = "t",
        .at = at,
        .body = "{}",
        .seq = 1,
        .prev = log.genesis,
        .hash = try log.v1.chainHash(a, "remote", 1, log.genesis, "t", at, "{}"),
    };
    const n = log.encodedLen(row);
    const packet = try a.alloc(u8, remote.len + 4 + n);
    defer a.free(packet);
    @memcpy(packet[0..remote.len], remote);
    std.mem.writeInt(u32, packet[remote.len..][0..4], @intCast(n), .little);
    log.encodeInto(packet[remote.len + 4 ..], row);
    for (0..2) |_| {
        var applied = try c.call(.log_import, packet);
        defer applied.deinit();
        try e.expectEqual(0, applied.code());
        try check(&c, .log_head, remote, first);
        try check(&c, .log_read, remote ++ first ++ first, packet[remote.len..]);
    }

    var bad = try c.snapshot(location, null);
    defer bad.deinit();
    try e.expectEqualStrings("InvalidPath", bad.reason());
    const inside = try std.fs.path.join(a, &.{ location, "child" });
    defer a.free(inside);
    var nested = try c.snapshot(inside, null);
    defer nested.deinit();
    try e.expectEqualStrings("InvalidPath", nested.reason());
    try e.expectError(error.FileNotFound, store.statFile(io, "child", .{}));
    const dest = try std.fs.path.join(a, &.{ runtime, "full" });
    defer a.free(dest);
    var full = try c.snapshot(dest, null);
    defer full.deinit();
    try e.expectEqual(0, full.code());
    const saved = try tmp.dir.readFileAlloc(io, "full/SNAPSHOT", a, .limited(1 << 20));
    defer a.free(saved);
    try e.expectEqualSlices(u8, saved, full.result()[4..]);
    try e.expect(std.mem.indexOf(u8, saved, "private-requests") == null);
    try e.expectError(error.FileNotFound, tmp.dir.statFile(io, "full/.embedder/rural-server/private-requests", .{}));
    try e.expectError(error.FileNotFound, tmp.dir.statFile(io, "full/.embedder/rural-server/private-address", .{}));
    const next = try std.fs.path.join(a, &.{ runtime, "incremental" });
    defer a.free(next);
    var incr = try c.snapshot(next, dest);
    defer incr.deinit();
    try e.expectEqual(0, incr.code());
    try e.expect(std.mem.indexOf(u8, incr.result()[4..], "\"incremental\":true") != null);
    try check(&c, .bye, "", "");
}

fn otherCharges(h: *Host, n: usize) void {
    h.lock.lockUncancelable(io);
    defer h.lock.unlock(io);
    h.charged = n;
}

test "transaction legacy host never acknowledges a retained result when replay runs out of credit" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.dir.realPath(io, &path)];
    const store = try tmp.dir.createDirPathOpen(io, "store", .{});
    defer store.close(io);
    var buf: [4096]u8 = undefined;
    const location = buf[0..try store.realPath(io, &buf)];
    const h = try Host.open(a, io, location, "local", runtime);
    defer h.close();
    var c = try Client.init(a, io, store, h.identity(), @splat(21));
    defer c.deinit();
    var service: Service = undefined;
    {
        try service.start(h, store, runtime, &c);
        defer service.join();
        defer c.disconnect();
        try lose(&c, &service, .log_append, record_bytes);
    }
    {
        try service.start(h, store, runtime, &c);
        defer otherCharges(h, 0);
        defer service.join();
        defer c.disconnect();
        otherCharges(h, 512 << 20);
        try e.expectError(error.ServerGone, c.retry());
        try e.expectEqual(0, c.slot.seen);
        try e.expectEqualSlices(u8, record_bytes, c.slot.unanswered().?.payload);
    }
    try service.start(h, store, runtime, &c);
    defer service.join();
    defer c.disconnect();
    var replay = try c.retry();
    defer replay.deinit();
    try e.expectEqual(0, replay.code());
    try check(&c, .log_head, local, first);
    try check(&c, .log_read, local ++ first ++ first, replay.result());
    try check(&c, .bye, "", "");
}

test "transaction legacy host compacts acknowledgments when every request is refused for memory" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.dir.realPath(io, &path)];
    const store = try tmp.dir.createDirPathOpen(io, "store", .{});
    defer store.close(io);
    var buf: [4096]u8 = undefined;
    const location = buf[0..try store.realPath(io, &buf)];
    const h = try Host.open(a, io, location, "local", runtime);
    defer h.close();
    var c = try Client.init(a, io, store, h.identity(), @splat(21));
    defer c.deinit();
    var service: Service = undefined;
    try service.start(h, store, runtime, &c);
    defer service.join();
    defer c.disconnect();
    defer otherCharges(h, 0);

    const empty_head = &@as([8]u8, @splat(0));
    try check(&c, .log_head, local, empty_head);
    try check(&c, .log_head, local, empty_head);
    for ([_]client.Operation{ .log_head, .log_append }) |op| {
        h.lock.lockUncancelable(io);
        const before = h.state.log.end;
        h.state.registry.compact_after = before;
        h.lock.unlock(io);
        otherCharges(h, 512 << 20);
        var refusal = try c.call(op, if (op == .log_head) local else record_bytes);
        defer refusal.deinit();
        try e.expectEqual(7, refusal.code());
        try e.expectEqualStrings("ServerMemoryFull", refusal.reason());

        h.lock.lockUncancelable(io);
        defer h.lock.unlock(io);
        // The extra Seen line crossed the lowered threshold and was folded
        // into the existing floor, even though no operation reached the engine.
        try e.expectEqual(before, h.state.log.end);
        try e.expect(h.state.registry.compact_after > before);
        try e.expectEqual(c.slot.seen - 1, (try h.state.registry.history.?.floors(c.slot.id)).seen);
    }
    otherCharges(h, 0);
    try check(&c, .log_head, local, empty_head);
    try check(&c, .bye, "", "");
}

test "transaction legacy host refills a verified gap without crediting its earlier claimant" {
    const abi = @import("grove_abi.zig").legacy_server;
    const support = @import("server/legacy_evidence.zig");
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.dir.realPath(io, &path)];
    const store = try tmp.dir.createDirPathOpen(io, "store", .{});
    defer store.close(io);
    var buf: [4096]u8 = undefined;
    const location = buf[0..try store.realPath(io, &buf)];
    const alice: client.Id = @splat(1);
    const bob: client.Id = @splat(2);
    const op = @intFromEnum(client.Operation.log_append);
    var placed: journal.Row = undefined;
    {
        const h = try Host.open(a, io, location, "local", runtime);
        defer h.close();
        const predicted = try abi.planAppend(a, h.writer, "local", "t", "2026-12-25T00:00:00Z", "{}");
        placed = .{ .id = alice, .number = 1, .node = "local", .sequence = 1, .hash = predicted.hash, .digest = journal.requestDigest(op, record_bytes) };
        const history = h.state.registry.history.?;
        try history.enroll(&h.state.log, alice);
        // Durable placement followed by process loss before the engine call.
        try history.placeRows(&h.state.log, &.{.{ .row = placed }});
    }
    {
        const h = try Host.open(a, io, location, "local", runtime);
        defer h.close();
        var c = try Client.init(a, io, store, h.identity(), bob);
        defer c.deinit();
        var service: Service = undefined;
        try service.start(h, store, runtime, &c);
        defer service.join();
        defer c.disconnect();
        var row = try c.call(.log_append, record_bytes);
        defer row.deinit();
        try e.expectEqual(0, row.code());
        try e.expectEqualSlices(u8, first, row.result()[4..12]);
        c.disconnect();
        service.join();
        try e.expectError(error.PlaceDiffers, support.vacant(h.writer, placed));
        try h.state.registry.history.?.compact(&h.state.log);
    }
    var interval: Interval = undefined;
    const Proof = struct {
        fn check(_: *anyopaque, _: journal.Id, request: journal.Number, _: journal.Digest) !custody {
            if (!std.meta.eql(request.id, @as(journal.Id, @splat(2)))) return error.WrongClaim;
            return .continuous;
        }
    };
    const h = try Host.openWithCustody(a, io, location, "local", runtime, .{ .context = &interval, .verify = Proof.check });
    defer h.close();
    var w: support.Witness = .{ .a = a, .writer = h.writer };
    defer w.clear();
    const history = h.state.registry.history.?;
    try e.expect((try history.replay(alice, 1, op, record_bytes, w.evidence())) == .in_doubt);
    try e.expect((try history.replay(bob, 1, op, record_bytes, w.evidence())) == .row_receipt);
    try history.resumeSeen(&h.state.log, alice, 1);
    try e.expect((try history.replay(bob, 1, op, record_bytes, w.evidence())) == .row_receipt);
}

const GroupReceipt = @import("storage/receipt_log.zig");
const GroupFields = @import("storage/store_payload.zig").Reader;
const group_at = "2026-12-29T00:00:00Z";
const group_append_prefix = local ++ "\x01\x00\x00\x00t\x14\x00\x00\x00" ++ group_at;

const GroupPeer = struct {
    caller: Client,
    service: Service = undefined,
    index: usize,
    thread: ?std.Thread = null,
    done: std.atomic.Value(bool) = .init(false),
    failure: ?anyerror = null,
    receipt_bytes: [192]u8 = undefined,
    receipt_len: usize = 0,

    fn soft(p: *const GroupPeer) bool {
        return p.index % 2 == 1;
    }

    fn run(p: *GroupPeer) void {
        defer p.done.store(true, .release);
        p.append() catch |err| {
            p.failure = err;
        };
    }

    fn append(p: *GroupPeer) !void {
        var body_buffer: [32]u8 = undefined;
        const body = try std.fmt.bufPrint(&body_buffer, "{{\"n\":{d}}}", .{p.index});
        var packet: [128]u8 = undefined;
        var w = std.Io.Writer.fixed(&packet);
        try w.writeAll(group_append_prefix);
        try w.writeInt(u32, @intCast(body.len), .little);
        try w.writeAll(body);
        var result = try p.caller.call(if (p.soft()) .log_append_soft else .log_append, w.buffered());
        defer result.deinit();
        try e.expectEqual(0, result.code());
        var answer_fields = GroupFields.init(result.result());
        const raw = try answer_fields.limitedBytes(p.receipt_bytes.len);
        const decoded = try GroupReceipt.decode(raw);
        try e.expectEqual(raw.len, decoded.consumed);
        try e.expectEqual(p.index + 1, decoded.receipt.seq);
        try e.expectEqualStrings("t", decoded.receipt.kind);
        try e.expectEqualStrings(group_at, decoded.receipt.at);
        try e.expectEqualStrings(body, decoded.receipt.body);
        if (p.soft()) try e.expectEqual(decoded.receipt.seq, try answer_fields.int(u64));
        try answer_fields.finish();
        @memcpy(p.receipt_bytes[0..raw.len], raw);
        p.receipt_len = raw.len;
    }
};

fn awaitGroup(h: *Host, peers: []GroupPeer) !void {
    h.lock.lockUncancelable(io);
    var released = false;
    var complete = false;
    defer {
        if (!released) h.lock.unlock(io);
        if (!complete) h.stop();
        for (peers) |*p| {
            if (p.thread) |thread| thread.join();
            p.thread = null;
        }
    }
    const queue_deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .raw = .fromSeconds(10), .clock = .awake });
    // Observe each new ticket before starting the next sender. All requests
    // remain in flight under the held engine lock, with a known FIFO order.
    for (peers, 1..) |*p, ready| {
        p.thread = try std.Thread.spawn(.{}, GroupPeer.run, .{p});
        while (h.queued() < ready) {
            if (p.done.load(.acquire)) return p.failure orelse error.AppendBeforeAdmission;
            if (queue_deadline.durationTo(.now(io, .awake)).raw.nanoseconds >= 0) return error.AppendQueueTimeout;
            try std.Io.sleep(io, .fromMilliseconds(1), .awake);
        }
    }
    try e.expectEqual(peers.len, h.queued());
    h.lock.unlock(io);
    released = true;
    const reply_deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .raw = .fromSeconds(10), .clock = .awake });
    for (peers) |*p| {
        while (!p.done.load(.acquire)) {
            if (reply_deadline.durationTo(.now(io, .awake)).raw.nanoseconds >= 0) return error.AppendReplyTimeout;
            try std.Io.sleep(io, .fromMilliseconds(1), .awake);
        }
        if (p.failure) |err| return err;
    }
    complete = true;
}

test "transaction legacy host gathers eight queued hard and soft appends in FIFO order" {
    const parent = try std.Io.Dir.openDirAbsolute(io, "/tmp", .{});
    defer parent.close(io);
    var nonce: [8]u8 = undefined;
    try io.randomSecure(&nonce);
    const leaf = "rur-group-".* ++ std.fmt.bytesToHex(nonce, .lower);
    try parent.createDir(io, &leaf, .fromMode(0o700));
    defer parent.deleteTree(io, &leaf) catch {};
    const tmp = try parent.openDir(io, &leaf, .{ .follow_symlinks = false });
    defer tmp.close(io);
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.realPath(io, &path)];
    const store = try tmp.createDirPathOpen(io, "store", .{});
    defer store.close(io);
    var buf: [4096]u8 = undefined;
    const location = buf[0..try store.realPath(io, &buf)];
    const h = try Host.open(a, io, location, "local", runtime);
    defer h.close();

    const count = 8;
    var peers: [count]GroupPeer = undefined;
    var prepared: usize = 0;
    var connected: usize = 0;
    defer {
        for (peers[0..prepared]) |*p| p.caller.disconnect();
        for (peers[0..connected]) |*p| p.service.join();
        for (peers[0..prepared]) |*p| p.caller.deinit();
    }
    for (&peers, 0..) |*p, index| {
        p.* = .{ .caller = try Client.init(a, io, store, h.identity(), @splat(@intCast(index + 41))), .index = index };
        prepared += 1;
        try p.service.start(h, store, runtime, &p.caller);
        connected += 1;
        // Every queued append must also retire an earlier response.
        try check(&p.caller, .log_head, local, &@as([8]u8, @splat(0)));
    }
    const syncs = h.state.log.sync_count;
    try awaitGroup(h, &peers);
    try e.expectEqual(count, h.largest_append_round);
    try e.expectEqual(syncs + 1, h.state.log.sync_count);
    for (&peers) |*p| try e.expectEqual(1, (try h.state.registry.history.?.floors(p.caller.slot.id)).seen);

    var total: [8]u8 = undefined;
    std.mem.writeInt(u64, &total, count, .little);
    try check(&peers[0].caller, .log_durable, local, &total);
    var readback = try peers[0].caller.call(.log_read, &(local.* ++ first.* ++ total));
    defer readback.deinit();
    try e.expectEqual(0, readback.code());
    var fields = GroupFields.init(readback.result());
    const durable = try fields.bytes();
    try fields.finish();
    var reader = GroupFields.init(durable);
    var previous = GroupReceipt.genesis;
    for (&peers) |*p| {
        const raw = try reader.take(p.receipt_len);
        try e.expectEqualSlices(u8, p.receipt_bytes[0..p.receipt_len], raw);
        const row = (try GroupReceipt.decode(raw)).receipt;
        try e.expect(GroupReceipt.v1.verifyNext("local", p.index, previous, row));
        previous = row.hash;
        if (p.soft()) {
            var seq: [8]u8 = undefined;
            std.mem.writeInt(u64, &seq, row.seq, .little);
            try check(&p.caller, .log_wait, &(local.* ++ seq ++ h.life), "");
        }
    }
    try reader.finish();
    for (&peers) |*p| {
        try check(&p.caller, .bye, "", "");
        p.service.join();
        if (p.service.failure) |err| return err;
    }
    try e.expectEqual(0, h.queued());
    try e.expectEqual(0, h.charged);
}

test "transaction legacy host shutdown leaves a queued retained append retry unresolved" {
    const Retry = struct {
        caller: *Client,
        done: std.Io.Event = .unset,
        err: ?anyerror = null,

        fn run(self: *@This()) void {
            defer self.done.set(io);
            var reply = self.caller.retry() catch |err| {
                self.err = err;
                return;
            };
            reply.deinit();
        }

        fn stopWhileQueued(self: *@This(), h: *Host) !void {
            h.lock.lockUncancelable(io);
            var locked = true;
            const thread = std.Thread.spawn(.{}, run, .{self}) catch |err| {
                h.lock.unlock(io);
                return err;
            };
            defer {
                if (locked) {
                    h.stopLockedForTest();
                    h.lock.unlock(io);
                }
                thread.join();
            }

            const deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{
                .raw = .fromSeconds(10),
                .clock = .awake,
            });
            while (h.queued() == 0) {
                if (deadline.durationTo(.now(io, .awake)).raw.nanoseconds >= 0) return error.RetryQueueTimeout;
                try std.Io.sleep(io, .fromMilliseconds(1), .awake);
            }
            h.stopLockedForTest();
            h.lock.unlock(io);
            locked = false;
            try self.done.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } });
        }
    };
    const parent = try std.Io.Dir.openDirAbsolute(io, "/tmp", .{});
    defer parent.close(io);
    var nonce: [8]u8 = undefined;
    try io.randomSecure(&nonce);
    const leaf = "rur-stop-".* ++ std.fmt.bytesToHex(nonce, .lower);
    try parent.createDir(io, &leaf, .fromMode(0o700));
    defer parent.deleteTree(io, &leaf) catch {};
    const tmp = try parent.openDir(io, &leaf, .{ .follow_symlinks = false });
    defer tmp.close(io);
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.realPath(io, &path)];
    const store = try tmp.createDirPathOpen(io, "store", .{});
    defer store.close(io);
    var buf: [4096]u8 = undefined;
    const location = buf[0..try store.realPath(io, &buf)];

    var original: native.Buffer = .{};
    defer native.free(original);
    var caller: ?Client = null;
    defer if (caller) |*c| c.deinit();
    var interval: Interval = undefined;
    var stopped_life: client.Id = undefined;
    {
        const h = try Host.open(a, io, location, "local", runtime);
        defer h.close();
        interval = .{ .store = h.identity() };
        stopped_life = h.life;
        caller = try Client.init(a, io, store, h.identity(), @splat(75));
        const c = &caller.?;
        var service: Service = undefined;
        try service.start(h, store, runtime, c);
        defer service.join();
        defer c.disconnect();
        try lose(c, &service, .log_append, record_bytes);
        try e.expectEqual(0, native.read(h.writer, "local", 5, 1, 2, &original));
        const record = try GroupReceipt.decode(original.ptr.?[0..original.len]);
        try e.expectEqual(original.len, record.consumed);
        try e.expectEqual(1, record.receipt.seq);

        try service.start(h, store, runtime, c);
        var retry: Retry = .{ .caller = c };
        try retry.stopWhileQueued(h);
        try e.expectEqual(@as(?anyerror, error.ServerGone), retry.err);
        const pending = c.slot.unanswered() orelse return error.RetryWasRetired;
        try e.expectEqual(.log_append, pending.metadata.operation);
        try e.expectEqual(1, pending.metadata.number);
        try e.expectEqual(0, pending.metadata.seen);
        try e.expectEqualSlices(u8, record_bytes, pending.payload);
        try e.expectEqual(0, c.slot.seen);
        try e.expect(!h.fatal());
    }

    const h = try Host.openWithCustody(a, io, location, "local", runtime, .{
        .context = &interval,
        .verify = Interval.attest,
    });
    defer h.close();
    try e.expect(!std.meta.eql(stopped_life, h.life));
    const c = &caller.?;
    var service: Service = undefined;
    try service.start(h, store, runtime, c);
    defer service.join();
    defer c.disconnect();
    var replay = try c.retry();
    defer replay.deinit();
    try e.expectEqual(0, replay.code());
    var result = GroupFields.init(replay.result());
    try e.expectEqualSlices(u8, original.ptr.?[0..original.len], try result.bytes());
    try result.finish();
    try e.expectEqual(1, interval.seen);
    try e.expectError(error.NoPendingRequest, c.retry());
    try check(c, .log_head, local, first);
    try check(c, .log_read, local ++ first ++ second, replay.result());
}

const AppendSyncPause = struct {
    const fault = @import("storage/grove_fault_io.zig");
    entered: std.Io.Event = .unset,
    release: std.Io.Event = .unset,
    fail_wait: bool,

    fn visit(context: *const anyopaque, point: fault.Point, _: u64) fault.Action {
        const self: *AppendSyncPause = @ptrCast(@alignCast(@constCast(context)));
        if (point != .file_sync or self.entered.isSet()) return .proceed;
        self.entered.set(io);
        self.release.waitUncancelable(io);
        return if (self.fail_wait) .sync_failure else .proceed;
    }
};

const DurableReads = struct {
    caller: *Client,
    mark: [8]u8,
    receipts: []const []const u8,
    done: std.Io.Event = .unset,
    failure: ?anyerror = null,

    fn run(self: *DurableReads) void {
        defer self.done.set(io);
        self.checkSnapshot() catch |err| {
            self.failure = err;
        };
    }

    fn checkSnapshot(self: *DurableReads) !void {
        try check(self.caller, .log_durable, local, &self.mark);
        const limit = "\x03\x00\x00\x00\x00\x00\x00\x00";
        var reply = try self.caller.call(.log_read, local ++ first ++ limit);
        defer reply.deinit();
        try e.expectEqual(0, reply.code());
        var result = GroupFields.init(reply.result());
        var records = GroupFields.init(try result.bytes());
        try result.finish();
        var previous = GroupReceipt.genesis;
        for (self.receipts, 0..) |receipt, i| {
            const actual = try records.take(receipt.len);
            try e.expectEqualSlices(u8, receipt, actual);
            const decoded = try GroupReceipt.decode(actual);
            try e.expectEqual(actual.len, decoded.consumed);
            try e.expect(GroupReceipt.v1.verifyNext("local", i, previous, decoded.receipt));
            previous = decoded.receipt.hash;
        }
        try records.finish();
    }

    fn wait(self: *DurableReads, timeout: std.Io.Timeout) !void {
        self.done.waitTimeout(io, timeout) catch |err| switch (err) {
            error.Timeout => return error.DurableReadBlocked,
            else => return err,
        };
        if (self.failure) |err| return err;
    }
};

test "transaction legacy host serves the old durable view while a native append sync holds the next writer" {
    try exerciseReaderWindow(.complete);
}

test "transaction legacy host failed group sync fences the leader, queued writer and reader connection" {
    try exerciseReaderWindow(.failed);
}

test "transaction legacy host drops a disconnected queued writer before the native wait finishes" {
    try exerciseReaderWindow(.disconnect);
}

test "transaction legacy host answers a queued append after its sender half-closes" {
    try exerciseReaderWindow(.half_close);
}

fn exerciseReaderWindow(mode: enum { complete, failed, disconnect, half_close }) !void {
    const fail_wait = mode == .failed;
    const parent = try std.Io.Dir.openDirAbsolute(io, "/tmp", .{});
    defer parent.close(io);
    var nonce: [8]u8 = undefined;
    try io.randomSecure(&nonce);
    const leaf = "rur-read-".* ++ std.fmt.bytesToHex(nonce, .lower);
    try parent.createDir(io, &leaf, .fromMode(0o700));
    defer parent.deleteTree(io, &leaf) catch {};
    const tmp = try parent.openDir(io, &leaf, .{ .follow_symlinks = false });
    defer tmp.close(io);
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.realPath(io, &path)];
    const store = try tmp.createDirPathOpen(io, "store", .{});
    defer store.close(io);
    var buf: [4096]u8 = undefined;
    const location = buf[0..try store.realPath(io, &buf)];
    const h = try Host.open(a, io, location, "local", runtime);
    defer h.close();

    var peers: [3]GroupPeer = undefined;
    var prepared: usize = 0;
    var connected: usize = 0;
    // Keep an owned duplicate solely for cancellation. A failing Client
    // can close its original socket before the test joins its worker.
    var cancel_sockets: [3]std.Io.net.Stream = undefined;
    var cancel_count: usize = 0;
    var gate: AppendSyncPause = .{ .fail_wait = fail_wait };
    var before: DurableReads = undefined;
    var after: DurableReads = undefined;
    var all: [3][]const u8 = undefined;
    var read_thread: ?std.Thread = null;
    var finished = false;
    var hooked = false;
    defer {
        gate.release.set(io);
        if (!finished) for (cancel_sockets[0..cancel_count]) |stream| stream.shutdown(io, .both) catch {};
        for (cancel_sockets[0..cancel_count]) |stream| stream.close(io);
        if (read_thread) |thread| thread.join();
        for (peers[0..prepared]) |*p| {
            if (p.thread) |thread| thread.join();
            p.caller.disconnect();
        }
        for (peers[0..connected]) |*p| p.service.join();
        // Server-side operations may still be finishing after client
        // sockets wake. Remove the borrowed hook only after they join.
        if (hooked) h.writer.durable.?.fault = .{};
        for (peers[0..prepared]) |*p| p.caller.deinit();
    }
    for (&peers, 0..) |*p, index| {
        p.* = .{ .caller = try Client.init(a, io, store, h.identity(), @splat(@intCast(index + 81))), .index = index };
        prepared += 1;
        try p.service.start(h, store, runtime, &p.caller);
        connected += 1;
        var stream = p.caller.stream.?;
        const handle = std.c.fcntl(stream.socket.handle, std.c.F.DUPFD_CLOEXEC, @as(c_int, 0));
        if (handle < 0) return error.SocketDuplicateFailed;
        stream.socket.handle = handle;
        cancel_sockets[cancel_count] = stream;
        cancel_count += 1;
    }
    try peers[0].append();
    const old = [_][]const u8{peers[0].receipt_bytes[0..peers[0].receipt_len]};
    before = .{ .caller = &peers[0].caller, .mark = first.*, .receipts = &old };
    h.writer.durable.?.fault = .{ .context = &gate, .callback = AppendSyncPause.visit };
    hooked = true;

    const wait: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } };
    peers[1].thread = try std.Thread.spawn(.{}, GroupPeer.run, .{&peers[1]});
    try gate.entered.waitTimeout(io, wait);
    try e.expect(!peers[1].done.load(.acquire));

    const already_running = h.queued();
    peers[2].thread = try std.Thread.spawn(.{}, GroupPeer.run, .{&peers[2]});
    const queue_deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{
        .raw = .fromSeconds(5),
        .clock = .awake,
    });
    while (h.queued() <= already_running) {
        if (peers[2].done.load(.acquire)) return peers[2].failure orelse error.AppendBeforeAdmission;
        if (queue_deadline.durationTo(.now(io, .awake)).raw.nanoseconds >= 0) return error.AppendQueueTimeout;
        try std.Io.sleep(io, .fromMilliseconds(1), .awake);
    }

    // The host has queued the complete request. Close the client's write
    // side while it is still waiting, leaving the read side for the answer.
    if (mode == .half_close) try cancel_sockets[2].shutdown(io, .send);
    read_thread = try std.Thread.spawn(.{}, DurableReads.run, .{&before});
    try before.wait(wait);
    read_thread.?.join();
    read_thread = null;
    try e.expect(!gate.release.isSet());
    try e.expect(!peers[1].done.load(.acquire));
    try e.expect(!peers[2].done.load(.acquire));
    try e.expect(h.queued() > already_running);

    if (mode == .disconnect) {
        try cancel_sockets[2].shutdown(io, .both);
        cancel_sockets[2].close(io);
        cancel_count -= 1;
        const deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{
            .raw = .fromSeconds(5),
            .clock = .awake,
        });
        while (h.queued() > already_running) {
            if (deadline.durationTo(.now(io, .awake)).raw.nanoseconds >= 0) return error.DisconnectedWriterStillQueued;
            try std.Io.sleep(io, .fromMilliseconds(2), .awake);
        }
        try e.expect(!gate.release.isSet());
        try e.expect(!peers[1].done.load(.acquire));
    }

    gate.release.set(io);
    const reply_deadline = std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{
        .raw = .fromSeconds(5),
        .clock = .awake,
    });
    for (peers[1..]) |*p| {
        while (!p.done.load(.acquire)) {
            if (reply_deadline.durationTo(.now(io, .awake)).raw.nanoseconds >= 0) return error.AppendReplyTimeout;
            try std.Io.sleep(io, .fromMilliseconds(1), .awake);
        }
        if (fail_wait or (mode == .disconnect and p.index == 2)) {
            try e.expectEqual(@as(?anyerror, error.ServerGone), p.failure);
            try e.expectEqual(0, p.receipt_len);
        } else if (p.failure) |err| return err;
    }
    if (fail_wait) {
        try e.expect(h.fatal());
        try e.expectError(error.ServerGone, peers[0].caller.call(.log_head, local));
        finished = true;
        return;
    }
    for (&peers, &all) |*p, *bytes| bytes.* = p.receipt_bytes[0..p.receipt_len];
    after = if (mode == .disconnect)
        .{ .caller = &peers[0].caller, .mark = second.*, .receipts = all[0..2] }
    else
        .{ .caller = &peers[0].caller, .mark = "\x03\x00\x00\x00\x00\x00\x00\x00".*, .receipts = &all };
    read_thread = try std.Thread.spawn(.{}, DurableReads.run, .{&after});
    try after.wait(wait);
    finished = true;
}

test "transaction legacy host withholds WELCOME on failed enrollment sync" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.dir.realPath(io, &path)];
    const store = try tmp.dir.createDirPathOpen(io, "store", .{});
    defer store.close(io);
    var buf: [4096]u8 = undefined;
    const location = buf[0..try store.realPath(io, &buf)];
    const h = try Host.open(a, io, location, "local", runtime);
    defer h.close();
    var caller = try Client.init(a, io, store, h.identity(), @splat(18));
    defer caller.deinit();
    const before = h.state.log.end;
    const synced = h.state.log.sync_count;
    h.state.log.fail_sync_for_test = true;
    var service: Service = undefined;
    // Even if the client unexpectedly attaches, close it before joining.
    defer service.join();
    defer caller.disconnect();
    try e.expectError(error.ServerGone, service.start(h, store, runtime, &caller));
    try e.expectEqual(error.OutcomeUnknown, service.failure.?);
    try e.expect(h.state.log.end > before);
    try e.expectEqual(synced, h.state.log.sync_count);
    try e.expect(h.state.log.poisoned and h.fatal());
}

test "transaction legacy host lost refusal stays a mismatch across restart with unchanged values" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var path: [4096]u8 = undefined;
    const runtime = path[0..try tmp.dir.realPath(io, &path)];
    const store = try tmp.dir.createDirPathOpen(io, "store", .{});
    defer store.close(io);
    var buf: [4096]u8 = undefined;
    const location = buf[0..try store.realPath(io, &buf)];
    const key = "\x01\x00\x00\x00k".*;
    const old = arena.blake3Multihash("current");
    const newer = arena.blake3Multihash("replacement");
    const missing: [35]u8 = @splat(0);
    const install = key ++ missing ++ old;
    const conflict = key ++ missing ++ newer;
    var caller: Client = undefined;
    var initialized = false;
    defer if (initialized) caller.deinit();
    var service: Service = undefined;
    {
        const h = try Host.open(a, io, location, "local", runtime);
        defer h.close();
        caller = try Client.init(a, io, store, h.identity(), @splat(79));
        initialized = true;
        try service.start(h, store, runtime, &caller);
        defer service.join();
        defer caller.disconnect();
        try check(&caller, .cas, &install, &missing);
        try lose(&caller, &service, .cas, &conflict);
    }
    const h = try Host.open(a, io, location, "local", runtime);
    defer h.close();
    try service.start(h, store, runtime, &caller);
    defer service.join();
    defer caller.disconnect();
    // A refused swap leaves no successful placement. Under RU-05 §6.3 the
    // retry rechecks the same condition against the unchanged current value.
    var replay = try caller.retry();
    defer replay.deinit();
    try e.expectEqual(6, replay.code());
    try e.expectEqualStrings("CasMismatch", replay.reason());
    try e.expectEqualSlices(u8, &([_]u8{1} ++ old), replay.result());
    try check(&caller, .get_key, &key, &([_]u8{1} ++ old));
    try check(&caller, .bye, "", "");
}
