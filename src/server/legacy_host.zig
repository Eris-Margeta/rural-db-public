//! Same-user RUR1 host for a single Format-2 writer and request journal.
//! Host lifetime: open, start one serve per accepted socket, stop, join all
//! serves, then close. The application owns the accept loop.
const std = @import("std");
const Io = std.Io;
const adapter = @import("frame_adapter.zig");
const frame = adapter.frame;
const session = @import("session.zig");
const listener = @import("listener.zig");
const registry = @import("legacy_registry.zig");
const engine = @import("legacy_engine.zig");
const egress = @import("legacy_egress.zig");
const reads = @import("legacy_reads.zig");
const objects = @import("legacy_objects.zig");
const copy = @import("legacy_copy.zig");
const Plans = @import("legacy_reclaim.zig").Plans;
const Scan = @import("legacy_scan.zig").Scan;
const append = @import("legacy_append.zig");
const swap = @import("legacy_swap.zig");
const witness = @import("legacy_evidence.zig");
pub const Custody = witness.Custody;
const journal = @import("request_journal.zig");
const fields = @import("../storage/store_payload.zig");
const small = 2 << 20;
const shared_limit = 512 << 20;

pub const Host = struct {
    a: std.mem.Allocator,
    io: Io,
    writer: *engine.Engine,
    address: listener.Listener,
    meta: Io.Dir,
    state: registry.Opened,
    node: []const u8,
    life: journal.Id,
    lock: Io.Mutex = .init,
    // Drop the actor mutex only across native log waits. Defer replacement,
    // cleanup, snapshot bookkeeping and compaction until confirmation.
    on_disk: bool = false,
    disk_idle: Io.Condition = .init,
    peers: [listener.max_clients * 2]?*Peer = @splat(null),
    stopping: bool = false,
    failed: bool = false,
    charged: usize = 0,
    plans: Plans = .{},
    gate: Gate = .{},
    stop_writes: egress.Stop,
    largest_append_round: usize = 0,

    pub fn queued(h: *Host) usize {
        h.gate.mutex.lockUncancelable(h.io);
        defer h.gate.mutex.unlock(h.io);
        var count: usize = @intFromBool(h.gate.turns.running != null);
        for (h.gate.turns.entries) |opt| {
            const entry = opt orelse continue;
            if (entry.ready) count += 1;
        }
        return count;
    }

    /// Publish the socket only after engine recovery, LOCK acquisition,
    /// validation of the entire private journal and client reconstruction.
    pub fn open(a: std.mem.Allocator, io: Io, path: []const u8, node: []const u8, xdg: ?[]const u8) !*Host {
        return openWithCustody(a, io, path, node, xdg, null);
    }

    pub fn openWithCustody(a: std.mem.Allocator, io: Io, path: []const u8, node: []const u8, xdg: ?[]const u8, prior: ?Custody) !*Host {
        const h = try a.create(Host);
        errdefer a.destroy(h);
        const writer = try engine.open(path, node);
        errdefer engine.close(writer);
        const name = try a.dupe(u8, node);
        errdefer a.free(name);
        const dir = engine.dir(writer);
        const meta = try listener.metadata(io, dir, true);
        errdefer meta.close(io);
        var life: journal.Id = undefined;
        try io.randomSecure(&life);
        var proof: witness.Witness = .{ .a = a, .writer = writer, .prior = prior, .recovering = true };
        defer proof.clear();
        var state = try registry.Registry.openManaged(a, io, meta, engine.identity(writer), life, proof.evidence(), .{ .context = writer, .check = witness.vacant });
        errdefer state.close();
        var stop_writes = try egress.Stop.init();
        errdefer stop_writes.deinit();
        const address = try listener.Listener.bind(io, dir, xdg);
        h.* = .{ .a = a, .io = io, .writer = writer, .address = address, .meta = meta, .state = state, .node = name, .life = life, .stop_writes = stop_writes };
        return h;
    }

    pub fn identity(h: *Host) journal.Id {
        return engine.identity(h.writer);
    }

    pub fn stop(h: *Host) void {
        h.lock.lockUncancelable(h.io);
        defer h.lock.unlock(h.io);
        h.stopLocked();
    }

    pub fn stopLockedForTest(h: *Host) void {
        if (!@import("builtin").is_test) @compileError("test-only controlled shutdown");
        h.stopLocked();
    }

    fn stopLocked(h: *Host) void {
        if (h.stopping) return;
        h.stopping = true;
        h.gate.stop(h.io);
        h.stop_writes.signal();
        h.address.unpublish();
        for (h.peers) |opt| if (opt) |p| {
            p.stream.shutdown(h.io, .recv) catch {};
        };
    }

    pub fn fatal(h: *Host) bool {
        h.lock.lockUncancelable(h.io);
        defer h.lock.unlock(h.io);
        return h.failed;
    }

    fn fence(h: *Host) void {
        h.stopping = true;
        h.failed = true;
        h.gate.stop(h.io);
        h.stop_writes.abort();
        for (h.peers) |opt| if (opt) |p| {
            p.stream.shutdown(h.io, .both) catch {};
        };
    }

    pub fn close(h: *Host) void {
        for (h.peers) |opt| std.debug.assert(opt == null);
        std.debug.assert(h.charged == 0);
        h.address.close();
        h.stop_writes.deinit();
        h.state.close();
        h.meta.close(h.io);
        if (h.failed) @import("../grove_abi.zig").legacy_server.abandon(h.writer) else engine.close(h.writer);
        h.a.free(h.node);
        h.a.destroy(h);
    }

    fn enter(h: *Host, p: *Peer) !usize {
        h.lock.lockUncancelable(h.io);
        defer h.lock.unlock(h.io);
        if (h.stopping) return error.ServerStopping;
        for (&h.peers, 0..) |*slot, i| if (slot.* == null) {
            slot.* = p;
            return i;
        };
        return error.TooManyClients;
    }

    fn leave(h: *Host, p: *Peer, index: usize) void {
        h.lock.lockUncancelable(h.io);
        defer h.lock.unlock(h.io);
        // No journal work while rows are awaiting confirmation. End the
        // connection's memory, reader and native handle leases immediately.
        p.dropResources();
        h.awaitWriter();
        if (p.token) |token| h.gate.detach(h.io, token);
        if (!h.failed) {
            if (p.token) |token| h.state.registry.detach(&h.state.log, token, false) catch h.fence();
        }
        h.peers[index] = null;
    }

    fn awaitWriter(h: *Host) void {
        while (h.on_disk) h.disk_idle.waitUncancelable(h.io, &h.lock);
    }

    fn beforeWait(ctx: *anyopaque) void {
        const h: *Host = @ptrCast(@alignCast(ctx));
        std.debug.assert(!h.on_disk);
        h.on_disk = true;
        h.gate.openReads(h.io);
        h.lock.unlock(h.io);
    }

    fn afterWait(ctx: *anyopaque, success: bool) bool {
        const h: *Host = @ptrCast(@alignCast(ctx));
        if (!success) h.stop_writes.abort();
        // Never hold the actor mutex here. An admitted reader can still be
        // waiting to acquire it. Closing admission first bounds the drain.
        h.gate.drainReads(h.io);
        h.lock.lockUncancelable(h.io);
        h.on_disk = false;
        h.disk_idle.broadcast(h.io);
        if (!success) h.fence();
        return success and !h.failed;
    }

    /// The caller gives up ownership even on error. Clients never hold
    /// the writer while reading, fragmenting or flushing a socket.
    pub fn serve(h: *Host, stream: Io.net.Stream) !void {
        defer stream.close(h.io);
        try listener.authenticate(stream);
        var p: Peer = .{ .host = h, .stream = stream };
        var in_buf: [8192]u8 = undefined;
        var out_buf: [8192]u8 = undefined;
        var source = stream.reader(h.io, &in_buf);
        var target = egress.Egress.init(stream, &h.stop_writes, &out_buf);
        const reader = &source.interface;
        const writer = &target.interface;
        const index = h.enter(&p) catch |err| return refuse(writer, greeting, err);
        defer h.leave(&p, index);
        const first = (adapter.receive(h.a, reader, .{ .kind = .request, .max_payload = 40 }) catch |err| return refuse(writer, greeting, protocolError(err))) orelse return;
        var hello = switch (first) {
            .message => |value| value,
            .refusal => |f| return refuse(writer, f.metadata, if (f.metadata.operation == .hello) f.reason else error.HelloExpected),
        };
        defer hello.deinit();
        if (hello.metadata.operation != .hello) return refuse(writer, hello.metadata, error.HelloExpected);
        const offer = try session.Hello.parse(hello.payload);
        if (!std.meta.eql(offer.target, h.address.owner)) return refuse(writer, greeting, error.WrongStore);
        {
            const payload = p.enroll(offer) catch |err| switch (err) {
                error.ClientIdTaken, error.ClientForgotten, error.TooManyClients, error.ServerStopping => return refuse(writer, greeting, err),
                else => return err,
            };
            defer h.a.free(payload);
            try respond(writer, greeting, 0, payload);
        }
        while (true) {
            defer p.release();
            var echo: ?frame.Metadata = null;
            const incoming = (adapter.receive(h.a, reader, .{
                .kind = .request,
                .first_metadata = &echo,
                .admission = .{ .context = &p, .allow = Peer.reserve },
            }) catch |err| {
                if (err == error.ReadFailed or err == error.Truncated) return;
                // An invalid continuation may belong to a durable but
                // unanswered request. Never retire it with a correlated
                // Malformed before authenticating the complete replay.
                if (echo) |meta| if (p.unverified(meta.number)) return;
                return refuse(writer, echo orelse greeting, protocolError(err));
            }) orelse return;
            var maybe: ?adapter.Message = null;
            defer if (maybe) |*msg| msg.deinit();
            const meta = switch (incoming) {
                .message => |msg| blk: {
                    maybe = msg;
                    break :blk msg.metadata;
                },
                .refusal => |f| f.metadata,
            };
            if (meta.operation == .hello) return refuse(writer, meta, error.HelloExpected);
            const result = p.execute(meta, if (maybe) |msg| msg.payload else null) catch |err| switch (err) {
                error.NumberOutOfOrder => return refuse(writer, meta, err),
                // Until journal lookup, even an apparently new request can
                // be a retry of an already durable effect. EOF preserves
                // that uncertainty across both fatal and graceful stops.
                error.ServerStopping, error.Replaced, error.RetryUnverified => return,
                else => return err,
            };
            if (result) |answer| {
                defer answer.deinit(h.a);
                try respond(writer, meta, answer.code, answer.payload);
                if (meta.operation == .bye and answer.code == 0) return;
            } else if (maybe != null) {
                try refuse(writer, meta, error.ServerMemoryFull);
            } else {
                const f = incoming.refusal;
                try refuse(writer, meta, f.reason);
                if (f.close_stream) return;
            }
        }
    }
};

const Offer = struct {
    peer: *Peer,
    token: registry.Token,
    meta: frame.Metadata,
    payload: ?[]const u8,
    borrowed: bool = false,
    reading: bool = false,
    done: bool = false,
    result: anyerror!?engine.Reply = error.OutcomeUnknown,

    fn freshAppend(o: *const Offer, h: *Host) bool {
        if (o.payload == null or (o.meta.operation != .log_append and o.meta.operation != .log_append_soft)) return false;
        return !h.state.registry.history.?.retains(o.token.id, o.meta.number);
    }

    /// Only class R. Unknown opcodes, connection-owned state, explicit
    /// waits, snapshots, maintenance and all mutations stay on the writer.
    fn readOnly(o: *const Offer) bool {
        return switch (o.meta.operation) {
            .arena_get, .arena_has, .arena_sealed_meta, .arena_collected, .map_empty, .map_get_sealed, .map_diff, .map_len, .log_durable, .log_read, .log_head, .get_key, .stats, .open_report, .refresh, .is_read_only => true,
            .scan => Scan.canBypass(o.payload orelse return false),
            else => false,
        };
    }
};

const SnapshotTurn = struct {
    host: *Host,
    token: registry.Token,
    running: *bool,

    fn release(context: *anyopaque) void {
        const self: *SnapshotTurn = @ptrCast(@alignCast(context));
        const h = self.host;
        std.debug.assert(self.running.*);
        h.gate.finish(h.io, self.token);
        self.running.* = false;
        h.lock.unlock(h.io);
    }
};

const Peer = struct {
    /// Points to the synchronous caller's stack. Protected by Gate.mutex.
    waiting: ?*Offer = null,
    host: *Host,
    stream: Io.net.Stream,
    token: ?registry.Token = null,
    resources: engine.Resources = .{},
    charge: usize = 0,
    scan: Scan = .{},

    fn unverified(p: *Peer, number: u64) bool {
        const h = p.host;
        h.lock.lockUncancelable(h.io);
        defer h.lock.unlock(h.io);
        const token = p.token orelse return true;
        return h.stopping or h.state.registry.history.?.retains(token.id, number);
    }

    fn dropResources(p: *Peer) void {
        const h = p.host;
        if (p.token) |token| h.plans.disconnect(h.writer, token.generation);
        p.scan.deinit();
        p.scan = .{};
        p.resources.deinit(h.writer);
        p.resources = .{};
    }

    fn enroll(p: *Peer, offer: session.Hello) ![]u8 {
        const h = p.host;
        const payload = try session.welcome(h.a, h.node, h.identity(), h.life);
        errdefer h.a.free(payload);
        h.lock.lockUncancelable(h.io);
        defer h.lock.unlock(h.io);
        h.awaitWriter();
        if (h.stopping) return error.ServerStopping;
        const selected = h.state.registry.attach(&h.state.log, offer.id, offer.resume_id) catch |err| {
            if (h.state.registry.failed) h.fence();
            return err;
        };
        if (selected.replaced) |token| {
            for (h.peers) |opt| {
                const old = opt orelse continue;
                if (!std.meta.eql(old.token orelse continue, token)) continue;
                old.dropResources();
                old.stream.shutdown(h.io, .both) catch {};
                break;
            }
        }
        p.token = selected.token;
        try h.gate.attach(h.io, selected.token);
        const floors = payload[48 + h.node.len ..];
        std.mem.writeInt(u64, floors[0..8], selected.newest, .little);
        std.mem.writeInt(u64, floors[8..16], selected.seen, .little);
        std.mem.writeInt(u32, floors[16..20], 1, .little);
        return payload;
    }

    /// Charge oversized input before reading it. A partial header or stalled
    /// body cannot tie up the budget for an answer that does not yet exist.
    fn reserve(ctx: *anyopaque, header: frame.Header) bool {
        const p: *Peer = @ptrCast(@alignCast(ctx));
        const h = p.host;
        const n: usize = if (header.total > small) header.total else 0;
        // An ordinary request already fits the per-connection allowance.
        // Let it join the ready queue while another commit is at the disk.
        if (n == 0) return true;
        h.lock.lockUncancelable(h.io);
        defer h.lock.unlock(h.io);
        if (h.stopping or n > shared_limit - h.charged) return false;
        h.charged += n;
        p.charge = n;
        return true;
    }

    /// Reserve worst-case wire bytes during the writer turn. Release unused
    /// bytes before flushing. Engine scratch is accounted for separately.
    fn reserveAnswer(p: *Peer, op: frame.Operation) bool {
        const h = p.host;
        const n: usize = switch (op) {
            .arena_get, .log_read, .map_list, .map_list_entries, .map_diff, .open_report, .stats, .snapshot, .scan, .reclaim_plan => frame.max_message_payload,
            .reclaim_apply => 4096,
            .log_append, .log_append_soft => 4 << 20,
            else => fields.max_error_text + 4,
        };
        if (n > shared_limit - h.charged) return false;
        h.charged += n;
        p.charge += n;
        return true;
    }

    fn release(p: *Peer) void {
        const h = p.host;
        h.lock.lockUncancelable(h.io);
        defer h.lock.unlock(h.io);
        h.charged -= p.charge;
        p.charge = 0;
    }

    /// The socket write follows this serialized turn. "newest" includes
    /// prepared answers, whereas "seen" advances only on a client's ack.
    fn execute(p: *Peer, meta: frame.Metadata, payload: ?[]const u8) anyerror!?engine.Reply {
        const h = p.host;
        const token = p.token orelse return error.HelloExpected;
        var offer: Offer = .{ .peer = p, .token = token, .meta = meta, .payload = payload };
        if (!try h.gate.wait(h.io, &offer)) return offer.result;
        var running = true;
        defer if (running) {
            if (offer.reading) h.gate.releaseRead(h.io, token) else h.gate.finish(h.io, token);
        };
        h.lock.lockUncancelable(h.io);
        defer h.lock.unlock(h.io);
        std.debug.assert(h.on_disk == offer.reading);
        if (h.stop_writes.failed.load(.acquire)) return error.OutcomeUnknown;
        if (h.stopping) return error.ServerStopping;
        if (try hungUp(p.stream)) return error.Replaced;
        const history = h.state.registry.history.?;
        errdefer |err| if (err == error.OutcomeUnknown or err == error.PlaceDiffers or
            err == error.ReceiptUnavailable or history.failed or h.state.log.poisoned or h.state.registry.failed)
        {
            h.fence();
        };
        if (offer.freshAppend(h)) {
            var group: [listener.max_clients]*Offer = undefined;
            const ready = h.gate.collect(h, &offer, &group);
            defer h.gate.deliver(h.io, ready[1..]);
            try commitRound(h, ready);
            return offer.result;
        }
        const r = &h.state.registry;
        try r.admit(&h.state.log, token, meta.number, meta.seen);
        if (payload == null or !p.reserveAnswer(meta.operation)) {
            // Admission may have persisted a Seen line even if this turn
            // cannot verify or answer the current operation.
            if (!offer.reading) try r.maintain(&h.state.log);
            // A complete transport refusal would let the caller retire an
            // already committed request whose answer may have been lost.
            if (history.retains(token.id, meta.number)) return error.RetryUnverified;
            try r.answered(token, meta.number);
            return null;
        }
        var answer: ?engine.Reply = null;
        errdefer if (answer) |value| value.deinit(h.a);
        if (payload) |bytes| {
            const who: journal.Number = .{ .id = token.id, .number = meta.number };
            var proof: witness.Witness = .{ .a = h.a, .writer = h.writer };
            defer proof.clear();
            // Check every number, including a non-K request or BYE trying to
            // reuse a kept number. Never let a different operation erase it.
            const replay = history.replay(who.id, who.number, @intFromEnum(meta.operation), bytes, proof.evidence()) catch |err| {
                if (err != error.RequestReused) return error.OutcomeUnknown;
                answer = .{ .code = 3, .payload = try h.a.dupe(u8, "\x0d\x00\x00\x00RequestReused") };
                try r.contest(token, meta.number);
                return answer;
            };
            if (meta.operation == .bye) {
                answer = .{ .code = 0, .payload = try h.a.dupe(u8, &.{ 0, 0, 0, 0 }) };
                try r.detach(&h.state.log, token, true);
                h.gate.detach(h.io, token);
                p.dropResources();
                p.token = null;
                return answer;
            }
            answer = switch (meta.operation) {
                .log_append, .log_append_soft, .log_wait => try append.dispatch(h.a, h.writer, history, &h.state.log, who, h.life, meta.operation, bytes, replay, proof.evidence()),
                .cas, .cas_all => try swap.dispatch(h.a, h.writer, history, &h.state.log, who, meta.operation, bytes, replay),
                .reclaim_plan, .reclaim_apply => try h.plans.dispatch(h.a, h.writer, token.generation, meta.operation, bytes),
                .log_import => try copy.importLog(h.a, h.writer, bytes),
                .scan => try p.scan.dispatch(h.a, h.writer, bytes),
                .snapshot => snapshot: {
                    // This metadata barrier can flush soft rows. Keep the
                    // turn until the native cut is pinned. Only the long
                    // immutable copy runs beside a later append.
                    var turn: SnapshotTurn = .{ .host = h, .token = token, .running = &running };
                    defer if (!running) {
                        h.lock.lockUncancelable(h.io);
                        h.awaitWriter();
                    };
                    break :snapshot try copy.snapshotAfterCut(h.a, h.writer, bytes, .{ .context = &turn, .release = SnapshotTurn.release });
                },
                else => if (reads.supports(meta.operation))
                    try reads.dispatch(h.a, h.writer, meta.operation, bytes)
                else if (objects.supports(meta.operation))
                    try objects.dispatch(h.a, h.writer, meta.operation, bytes)
                else
                    try engine.dispatchOwned(h.a, h.writer, &p.resources, meta.operation, bytes),
            };
            if (h.failed or h.stop_writes.failed.load(.acquire)) return error.OutcomeUnknown;
            if (answer.?.payload.len > p.charge) return error.AnswerBudgetExceeded;
            // Return the excess reservation before a slow consumer can
            // block on the first write. Keep the actual answer charged.
            const retained = answer.?.payload.len + if (bytes.len > small) bytes.len else 0;
            if (retained > p.charge) return error.AnswerBudgetExceeded;
            h.charged -= p.charge - retained;
            p.charge = retained;
        }
        try r.answered(token, meta.number);
        if (!offer.reading) try r.maintain(&h.state.log);
        return answer;
    }
};

/// The leader owns the writer while the other socket threads retain
/// their request bytes. A retry or non-append always keeps its place.
fn commitRound(h: *Host, ready: []const *Offer) !void {
    const r = &h.state.registry;
    var requests: [listener.max_clients]append.Request = undefined;
    var owners: [listener.max_clients]*Offer = undefined;
    var n: usize = 0;
    errdefer {
        if (r.history.?.staged_count != 0) r.history.?.failed = true;
        for (requests[0..n]) |item| if (item.answer) |reply| reply.deinit(h.a);
        for (ready) |o| o.result = error.OutcomeUnknown;
    }
    for (ready) |o| {
        if (try hungUp(o.peer.stream)) {
            o.result = error.Replaced;
            continue;
        }
        r.admitAppend(&h.state.log, o.token, o.meta.number, o.meta.seen) catch |err| switch (err) {
            error.NumberOutOfOrder, error.Replaced => {
                o.result = err;
                continue;
            },
            else => return err,
        };
        if (!o.peer.reserveAnswer(o.meta.operation)) {
            try r.answered(o.token, o.meta.number);
            o.result = null;
            continue;
        }
        owners[n] = o;
        requests[n] = .{
            .who = .{ .id = o.token.id, .number = o.meta.number },
            .op = o.meta.operation,
            .payload = o.payload.?,
        };
        n += 1;
    }
    if (n == 0) {
        try r.history.?.flushSeen(&h.state.log);
        return r.maintain(&h.state.log);
    }
    var proof: witness.Witness = .{ .a = h.a, .writer = h.writer };
    defer proof.clear();
    try append.dispatchWindow(h.a, h.writer, r.history.?, &h.state.log, requests[0..n], proof.evidence(), .{
        .context = h,
        .begin = Host.beforeWait,
        .end = Host.afterWait,
    });
    try r.history.?.flushSeen(&h.state.log);
    try distribute(h, owners[0..n], requests[0..n]);
}

/// Publish only after all confirmations, bookkeeping and compaction.
fn distribute(h: *Host, owners: []const *Offer, requests: []const append.Request) !void {
    const r = &h.state.registry;
    for (owners, requests) |o, item| {
        const reply = item.answer orelse return error.OutcomeUnknown;
        const bytes = o.payload.?;
        const retained = reply.payload.len + if (bytes.len > small) bytes.len else 0;
        if (retained > o.peer.charge) return error.OutcomeUnknown;
        try r.answered(o.token, o.meta.number);
        h.charged -= o.peer.charge - retained;
        o.peer.charge = retained;
    }
    try r.maintain(&h.state.log);
    h.largest_append_round = @max(h.largest_append_round, requests.len);
    for (owners, requests) |o, item| o.result = item.answer;
}

const greeting: frame.Metadata = .{ .kind = .request, .operation = .hello, .number = 0 };
fn protocolError(err: anyerror) anyerror {
    return switch (err) {
        error.RequestTooLarge, error.VersionUnsupported => err,
        else => error.Malformed,
    };
}
fn refuse(writer: *Io.Writer, meta: frame.Metadata, reason: anyerror) !void {
    const code: u32 = switch (reason) {
        error.Malformed, error.HelloExpected, error.NumberOutOfOrder => 3,
        error.RequestTooLarge, error.TooManyClients, error.ServerMemoryFull => 7,
        error.WrongStore, error.ClientIdTaken => 11,
        error.ClientForgotten => 12,
        else => 8,
    };
    const name = @errorName(reason);
    var buf: [fields.max_error_text + 4]u8 = undefined;
    if (name.len > fields.max_error_text) return error.Malformed;
    std.mem.writeInt(u32, buf[0..4], @intCast(name.len), .little);
    @memcpy(buf[4..][0..name.len], name);
    return respond(writer, meta, code, buf[0 .. 4 + name.len]);
}
fn respond(writer: *Io.Writer, meta: frame.Metadata, code: u32, payload: []const u8) !void {
    try adapter.send(writer, frame.max_message_payload, .{ .operation = meta.operation, .number = meta.number, .kind = .answer, .code = code }, payload);
    try writer.flush();
}
// Separate from the engine lock so completed requests can enter the queue
// while another client's commit is waiting for its durability barrier.
// Never acquire the writer while holding this mutex.
const Gate = struct {
    turns: @import("legacy_turns.zig").Turns = .{},
    mutex: Io.Mutex = .init,
    changed: Io.Condition = .init,
    epoch: std.atomic.Value(u32) = .init(0),

    fn notify(g: *Gate, io: Io) void {
        g.changed.broadcast(io);
        _ = g.epoch.fetchAdd(1, .release);
        io.futexWake(u32, &g.epoch.raw, std.math.maxInt(u32));
    }

    fn attach(g: *Gate, io: Io, token: registry.Token) !void {
        g.mutex.lockUncancelable(io);
        defer g.mutex.unlock(io);
        try g.turns.attach(token);
        g.notify(io);
    }
    fn detach(g: *Gate, io: Io, token: registry.Token) void {
        g.mutex.lockUncancelable(io);
        defer g.mutex.unlock(io);
        g.turns.detach(token);
        g.notify(io);
    }
    fn stop(g: *Gate, io: Io) void {
        g.mutex.lockUncancelable(io);
        defer g.mutex.unlock(io);
        g.turns.stop();
        g.notify(io);
    }
    fn wait(g: *Gate, io: Io, offer: *Offer) !bool {
        g.mutex.lockUncancelable(io);
        defer g.mutex.unlock(io);
        const token = offer.token;
        if (offer.readOnly()) try g.turns.enqueueRead(token) else try g.turns.enqueue(token);
        offer.peer.waiting = offer;
        defer offer.peer.waiting = null;
        errdefer {
            g.turns.cancel(token);
            g.notify(io);
        }
        while (!offer.done) {
            if (!offer.borrowed and try g.turns.take(token)) return true;
            if (!offer.borrowed and offer.readOnly() and try g.turns.takeRead(token)) {
                offer.reading = true;
                return true;
            }
            if (offer.borrowed) {
                // Publication owns the payload until deliver(), even after
                // shutdown or peer death. No deadline can revoke this loan.
                g.changed.waitUncancelable(io, &g.mutex);
                continue;
            }
            // Scheduling remains event-driven. Only calls still waiting
            // after a bounded interval need an extra socket liveness check.
            const before = g.epoch.load(.acquire);
            g.mutex.unlock(io);
            io.futexWaitTimeout(u32, &g.epoch.raw, before, .{ .duration = .{
                .raw = .fromMilliseconds(100),
                .clock = .awake,
            } }) catch {};
            g.mutex.lockUncancelable(io);
            if (!offer.borrowed and try hungUp(offer.peer.stream)) return error.Replaced;
        }
        return false;
    }
    fn openReads(g: *Gate, io: Io) void {
        g.mutex.lockUncancelable(io);
        defer g.mutex.unlock(io);
        if (!g.turns.stopped) g.turns.beginReads();
        g.notify(io);
    }
    fn drainReads(g: *Gate, io: Io) void {
        g.mutex.lockUncancelable(io);
        defer g.mutex.unlock(io);
        g.turns.endReads();
        while (g.turns.reading()) g.changed.waitUncancelable(io, &g.mutex);
    }
    fn releaseRead(g: *Gate, io: Io, token: registry.Token) void {
        g.mutex.lockUncancelable(io);
        defer g.mutex.unlock(io);
        g.turns.finishRead(token) catch unreachable;
        g.notify(io);
    }
    /// Host.lock prevents enrollment or replacement during collection.
    /// Gate.mutex protects queued callers against a simultaneous take.
    fn collect(g: *Gate, h: *Host, leader: *Offer, group: *[listener.max_clients]*Offer) []const *Offer {
        g.mutex.lockUncancelable(h.io);
        defer g.mutex.unlock(h.io);
        group[0] = leader;
        var count: usize = 1;
        while (count < group.len) {
            const next = g.turns.nextWaiting() orelse break;
            const offer = for (h.peers) |opt| {
                const p = opt orelse continue;
                const o = p.waiting orelse continue;
                if (std.meta.eql(o.token, next)) break o;
            } else unreachable;
            if (!offer.freshAppend(h)) break;
            g.turns.borrow(leader.token, next) catch break;
            offer.borrowed = true;
            group[count] = offer;
            count += 1;
        }
        return group[0..count];
    }

    fn deliver(g: *Gate, io: Io, others: []const *Offer) void {
        if (others.len == 0) return;
        g.mutex.lockUncancelable(io);
        defer g.mutex.unlock(io);
        for (others) |other| other.done = true;
        g.notify(io);
    }

    fn finish(g: *Gate, io: Io, token: registry.Token) void {
        g.mutex.lockUncancelable(io);
        defer g.mutex.unlock(io);
        g.turns.finish(token) catch unreachable;
        g.notify(io);
    }
};

fn hungUp(stream: Io.net.Stream) !bool {
    // A half-close still permits a reply. Only abandon a full disconnect
    // or a broken descriptor. Never consume a pipelined frame here.
    const posix = std.posix;
    // Darwin reports no hangup with an empty event mask and reports a
    // sender's half-close as POLLHUP when polling for input. Inspect the
    // output direction so a peer can still shut down writes and read back.
    var fds = [_]posix.pollfd{.{ .fd = stream.socket.handle, .events = posix.POLL.OUT, .revents = 0 }};
    _ = try posix.poll(&fds, 0);
    return fds[0].revents & (posix.POLL.ERR | posix.POLL.HUP | posix.POLL.NVAL) != 0;
}

test "transaction legacy host fatal teardown cannot settle an unverified soft row" {
    const native = @import("../grove_abi.zig").legacy_server;
    const e = std.testing;
    const io = e.io;
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var root: [4096]u8 = undefined;
    const runtime = root[0..try tmp.dir.realPath(io, &root)];
    const store = try tmp.dir.createDirPathOpen(io, "store", .{});
    defer store.close(io);
    var buf: [4096]u8 = undefined;
    const path = buf[0..try store.realPath(io, &buf)];
    {
        const h = try Host.open(e.allocator, io, path, "local", runtime);
        defer h.close();
        var out: native.Buffer = .{};
        defer native.freeBuffer(out);
        var seq: u64 = 0;
        try e.expectEqual(0, native.appendSoft(h.writer, "local", 5, "t", 1, "2026-12-29T00:00:00Z", 20, "{}", 2, &out, &seq));
        try e.expectEqual(1, seq);
        // Model a placement mismatch between append_soft and log_wait.
        h.fence();
        h.stop();
        try e.expect(h.fatal());
    }
    const reopened = try Host.open(e.allocator, io, path, "local", runtime);
    defer reopened.close();
    var sequence: u64 = 999;
    try e.expectEqual(0, native.logDurable(reopened.writer, "local", 5, &sequence));
    try e.expectEqual(0, sequence);
    reopened.stop();
    try e.expectError(error.FileNotFound, reopened.meta.statFile(io, "private-address", .{}));
}
