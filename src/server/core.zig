//! Transaction-only RUR1 service. The host owns the store and supplies an
//! authenticated Access for each stream. Slow sockets never hold the writer.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const tx = @import("../storage/transaction_commit.zig");
const dispatch = @import("../storage/transaction_dispatch.zig").dispatch;
const payload = @import("../storage/store_payload.zig");
const adapter = @import("frame_adapter.zig");
const frame = adapter.frame;
const session = @import("session.zig");
const listener = @import("listener.zig");
const queue = @import("queue.zig");
const t = tx.types;
const max_handshakes = listener.max_clients;
const max_connections = listener.max_clients + max_handshakes;
const options: adapter.SendOptions = .{ .mode = .transaction_v1, .max_payload = t.max_credit + 4 };

fn refusalCode(reason: anyerror) u32 {
    return switch (reason) {
        error.NotFound => 1,
        error.Malformed, error.HelloExpected, error.NumberOutOfOrder, error.OperationConflict, error.IntentConflict, error.SerialGap, error.MissingCompare, error.InvalidQuantity, error.PinConflict => 3,
        error.CompareFailed, error.StaleGeneration, error.FloorConflict, error.SequenceGap => 6,
        error.ServerMemoryFull, error.TooManyClients, error.RequestTooLarge, error.AnswerTooLarge, error.ReplayFull, error.OutOfMemory, error.NoSpaceLeft, error.InsufficientBalance, error.CreditTooSmall => 7,
        error.Corrupt => 10,
        error.PeerRefused, error.WrongStore, error.AccessDenied, error.StaleEpoch, error.ClientIdTaken => 11,
        error.OutcomeUnknown, error.ClientForgotten => 12,
        else => 8,
    };
}

fn answer(meta: frame.Metadata) frame.Metadata {
    return .{ .kind = .answer, .operation = meta.operation, .number = meta.number };
}

fn refuse(writer: *Io.Writer, meta: frame.Metadata, reason: anyerror) !void {
    var response = answer(meta);
    response.code = refusalCode(reason);
    const name = @errorName(reason);
    var buf: [4 + payload.max_error_text]u8 = undefined;
    if (name.len > payload.max_error_text) return error.Malformed;
    std.mem.writeInt(u32, buf[0..4], @intCast(name.len), .little);
    @memcpy(buf[4..][0..name.len], name);
    try adapter.send(writer, options.max_payload, response, buf[0 .. 4 + name.len]);
    try writer.flush();
}

/// Host-local counters for one Core lifetime. No client names, credentials,
/// request bytes or references to live service storage escape this snapshot.
pub const Pressure = struct {
    connections: usize,
    handshakes: usize,
    waiting_for_credit: usize,
    global_refusals: u64,
    busy: bool,
    turn_age_ns: ?u64,
    watching: usize,
    replying: usize,
    fenced: bool,
    queue: queue.Pressure,
};

pub const Core = struct {
    store: *tx.Store,
    registry: session.Registry,
    scheduler: queue.Queue,
    lock: Io.Mutex = .init,
    changed: Io.Condition = .init,
    turn_started: ?Io.Clock.Timestamp = null,
    watching: usize = 0,
    replying: usize = 0,
    waiting_for_credit: usize = 0,
    global_refusals: u64 = 0,
    fenced: bool = false,
    handshakes: usize = 0,
    connections: usize = 0,
    node: []const u8,

    /// Node name is borrowed for the service lifetime. The queue is fixed
    /// after startup. Enrollment cannot be expanded by a HELLO.
    pub fn init(store: *tx.Store, node: []const u8, ids: []const t.Id) !Core {
        if (node.len == 0 or node.len > 255) return error.InvalidNode;
        var scheduler = try queue.Queue.init(store.a, ids, .{ .turn_requests = 1 });
        errdefer scheduler.deinit() catch unreachable;
        const registry = session.Registry.open(store) catch |err| {
            if (err == error.OutcomeUnknown) store.stop();
            return err;
        };
        return .{ .store = store, .registry = registry, .scheduler = scheduler, .node = node };
    }

    /// The host closes the listener, stops the store and joins streams first.
    pub fn deinit(self: *Core) void {
        std.debug.assert(self.connections == 0 and self.handshakes == 0);
        std.debug.assert(self.turn_started == null and self.watching == 0 and self.replying == 0 and self.waiting_for_credit == 0);
        self.scheduler.deinit() catch unreachable;
        self.registry.close();
    }

    /// Only the scheduler lock is needed. A store operation may be blocked
    /// indefinitely inside a disk barrier while the host samples pressure.
    pub fn pressure(self: *Core) Pressure {
        const io = self.store.io;
        self.lock.lockUncancelable(io);
        defer self.lock.unlock(io);
        const age: ?u64 = if (self.turn_started) |start| blk: {
            const elapsed = start.durationTo(Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds;
            break :blk @intCast(std.math.clamp(elapsed, 0, std.math.maxInt(u64)));
        } else null;
        return .{
            .connections = self.connections,
            .handshakes = self.handshakes,
            .waiting_for_credit = self.waiting_for_credit,
            .global_refusals = self.global_refusals,
            .busy = self.turn_started != null,
            .turn_age_ns = age,
            .watching = self.watching,
            .replying = self.replying,
            .fenced = self.fenced,
            .queue = self.scheduler.pressure(),
        };
    }

    fn enter(self: *Core) !void {
        const io = self.store.io;
        try self.lock.lock(io);
        defer self.lock.unlock(io);
        if (self.fenced) return error.OutcomeUnknown;
        if (self.connections == max_connections or self.handshakes == max_handshakes) return error.TooManyClients;
        self.connections += 1;
        self.handshakes += 1;
    }

    fn finishHandshake(self: *Core) void {
        const io = self.store.io;
        self.lock.lockUncancelable(io);
        defer self.lock.unlock(io);
        self.handshakes -= 1;
    }

    fn leave(self: *Core, before_handshake: bool) void {
        const io = self.store.io;
        self.lock.lockUncancelable(io);
        defer self.lock.unlock(io);
        if (before_handshake) self.handshakes -= 1;
        self.connections -= 1;
    }

    fn wakeQueue(self: *Core) void {
        const io = self.store.io;
        self.lock.lockUncancelable(io);
        defer self.lock.unlock(io);
        self.changed.broadcast(io);
    }

    fn fence(self: *Core) void {
        const io = self.store.io;
        {
            self.lock.lockUncancelable(io);
            defer self.lock.unlock(io);
            self.fenced = true;
            self.scheduler.stop();
            self.changed.broadcast(io);
        }
        self.store.stop();
    }

    fn detach(self: *Core, token: session.Token, forget: bool) !void {
        self.registry.detach(token, forget) catch {
            self.fence();
            return error.OutcomeUnknown;
        };
    }

    fn admit(self: *Core, token: session.Token) !void {
        self.registry.admit(token) catch |err| {
            if (err == error.OutcomeUnknown) self.fence();
            return err;
        };
    }

    /// The caller holds lock. Mark the stack-owned admission granted before
    /// waking its worker, so cancellation can safely finish or unlink it.
    fn advance(self: *Core) void {
        if (self.turn_started != null or self.fenced) return;
        const turn = self.scheduler.takeTurn() orelse return;
        std.debug.assert(turn.count == 1);
        const pending: *Admission = @ptrCast(@alignCast(turn.items[0].context.?));
        self.turn_started = Io.Clock.Timestamp.now(self.store.io, .awake);
        pending.phase = .executing;
        self.changed.broadcast(self.store.io);
    }

    const Transport = struct {
        sent: u64 = 0,
        seen: u64 = 0,

        fn checkSeen(self: Transport, metadata: frame.Metadata) !void {
            if (metadata.seen < self.seen or metadata.seen > self.sent) return error.NumberOutOfOrder;
        }
    };

    const Admission = struct {
        core: *Core,
        connection: *const Monitor,
        token: session.Token,
        transport: Transport,
        ticket: ?queue.Ticket = null,
        refusal: ?struct { metadata: frame.Metadata, reason: anyerror } = null,
        phase: enum { pending, executing, watch, reply } = .pending,

        fn reserve(ptr: *anyopaque, header: frame.Header) bool {
            const self: *Admission = @ptrCast(@alignCast(ptr));
            self.reserveHeader(header) catch |err| {
                self.refusal = .{ .metadata = header.metadata, .reason = err };
                // The adapter would otherwise consume a refused body. End
                // the read side so a peer can receive the refusal without
                // supplying bytes for a request we cannot admit.
                self.connection.stream.shutdown(self.core.store.io, .recv) catch {};
                return false;
            };
            return true;
        }

        fn checkLive(self: *Admission) !void {
            if (self.connection.lost.load(.acquire)) return error.PeerDisconnected;
            if (self.core.fenced) return error.OutcomeUnknown;
        }

        fn reserveHeader(self: *Admission, header: frame.Header) !void {
            try self.transport.checkSeen(header.metadata);
            const core = self.core;
            const io = core.store.io;
            try core.lock.lock(io);
            defer core.lock.unlock(io);
            const bulk = header.metadata.operation == .arena_put;
            const mutating = switch (@intFromEnum(header.metadata.operation)) {
                0x0010, 0x0101, 0x0103, 0x0106 => true,
                else => false,
            };
            const cost: queue.Cost = .{
                .payload = header.total,
                .storage = if (mutating) @as(u64, header.total) + t.max_request else 0,
            };
            while (true) {
                try self.checkLive();
                self.ticket = core.scheduler.reserve(self.token.id, if (bulk) .bulk else .control, cost) catch |err| switch (err) {
                    error.Backpressure => {
                        core.waiting_for_credit += 1;
                        defer core.waiting_for_credit -= 1;
                        try core.changed.wait(io, &core.lock);
                        continue;
                    },
                    // Shared exhaustion is a definite resource refusal.
                    // Another principal's stalled response cannot park us.
                    error.GlobalCapacity => {
                        core.global_refusals +|= 1;
                        return error.ServerMemoryFull;
                    },
                    else => return err,
                };
                return;
            }
        }

        fn wait(self: *Admission) !void {
            const core = self.core;
            const io = core.store.io;
            try core.lock.lock(io);
            defer core.lock.unlock(io);
            try self.checkLive();
            try core.scheduler.submit(self.ticket.?, .other, self);
            core.advance();
            while (self.phase == .pending) {
                try core.changed.wait(io, &core.lock);
                try self.checkLive();
            }
        }

        fn endPhase(self: *Admission) void {
            switch (self.phase) {
                .pending => {},
                .executing => self.core.turn_started = null,
                .watch => self.core.watching -= 1,
                .reply => self.core.replying -= 1,
            }
            self.phase = .pending;
        }

        fn yieldTurn(self: *Admission, next: enum { watch, reply }) void {
            const core = self.core;
            const io = core.store.io;
            core.lock.lockUncancelable(io);
            defer core.lock.unlock(io);
            std.debug.assert(self.phase == .executing or (self.phase == .watch and next == .reply));
            self.endPhase();
            switch (next) {
                .watch => {
                    core.watching += 1;
                    self.phase = .watch;
                },
                .reply => {
                    core.replying += 1;
                    self.phase = .reply;
                },
            }
            core.advance();
        }

        fn release(self: *Admission) void {
            const ticket = self.ticket orelse return;
            const core = self.core;
            const io = core.store.io;
            core.lock.lockUncancelable(io);
            defer core.lock.unlock(io);
            if (self.phase != .pending) {
                self.endPhase();
                core.scheduler.finish(ticket) catch unreachable;
            } else {
                _ = core.scheduler.cancel(ticket) catch unreachable;
            }
            core.advance();
            core.changed.broadcast(io);
        }

        fn refuseAdmission(self: *Admission, writer: *Io.Writer) !void {
            const denied = self.refusal.?;
            switch (denied.reason) {
                error.PeerDisconnected, error.Replaced => return,
                error.OutcomeUnknown => {
                    self.core.fence();
                    return error.OutcomeUnknown;
                },
                error.Canceled => return error.Canceled,
                else => try refuse(writer, denied.metadata, denied.reason),
            }
        }
    };

    /// Run one connection on a host-owned I/O task. The caller closes the
    /// stream after return. OutcomeUnknown requires shutdown without a reply.
    pub fn serve(self: *Core, stream: Io.net.Stream, access: tx.Access) !void {
        const io = self.store.io;
        var read_buf: [8192]u8 = undefined;
        var write_buf: [8192]u8 = undefined;
        var input = stream.reader(io, &read_buf);
        var output = stream.writer(io, &write_buf);
        const reader = &input.interface;
        const writer = &output.interface;
        try listener.authenticate(stream);
        self.enter() catch |err| switch (err) {
            error.TooManyClients => return refuse(writer, greeting_metadata, err),
            else => return err,
        };
        var greeting = true;
        defer self.leave(greeting);
        const token = try self.handshake(stream, access, reader, writer) orelse return;
        self.finishHandshake();
        greeting = false;
        var attached = true;
        defer if (attached) self.detach(token, false) catch {};

        var connection = try Monitor.init(self, stream);
        defer connection.close();
        const monitor = try std.Thread.spawn(.{ .stack_size = 256 << 10 }, Monitor.run, .{&connection});
        defer connection.join(monitor);
        var transport: Transport = .{};
        var discovered = false;
        while (true) {
            const number = std.math.add(u64, transport.sent, 1) catch return;
            var pending: Admission = .{ .core = self, .connection = &connection, .token = token, .transport = transport };
            defer pending.release();
            const recv = adapter.receive(self.store.a, reader, .{
                .kind = .request,
                .mode = .transaction_v1,
                .max_payload = t.max_request,
                .order = .{ .exact = number },
                .admission = .{ .context = &pending, .allow = Admission.reserve },
            });
            if (pending.refusal != null) return pending.refuseAdmission(writer);
            const incoming = (recv catch |err| {
                if (connection.lost.load(.acquire)) return;
                return err;
            }) orelse return;
            const meta = switch (incoming) {
                inline else => |entry| entry.metadata,
            };
            if (incoming == .refusal) {
                transport.checkSeen(meta) catch |err| return refuse(writer, meta, err);
                try self.admit(token);
                try refuse(writer, meta, incoming.refusal.reason);
                if (incoming.refusal.close_stream) return;
                transport = .{ .sent = number, .seen = meta.seen };
                continue;
            }

            var message = incoming.message;
            defer message.deinit();
            pending.wait() catch |err| switch (err) {
                error.PeerDisconnected => return,
                error.OutcomeUnknown => {
                    self.fence();
                    return err;
                },
                else => return err,
            };
            if (connection.lost.load(.acquire)) return;
            try self.admit(token);
            if (meta.operation == .bye) {
                try self.detach(token, true);
                attached = false;
                pending.yieldTurn(.reply);
                try adapter.send(writer, options.max_payload, answer(meta), &.{ 0, 0, 0, 0 });
                return writer.flush();
            }
            const result = self.execute(token, access, &message, &pending, &discovered) catch |err| {
                if (err == error.OutcomeUnknown) {
                    self.fence();
                    return err;
                }
                pending.yieldTurn(.reply);
                if (connection.lost.load(.acquire)) return;
                try self.admit(token);
                try refuse(writer, meta, err);
                transport = .{ .sent = number, .seen = meta.seen };
                continue;
            };
            defer self.store.a.free(result);
            pending.yieldTurn(.reply);
            try self.admit(token);
            if (meta.operation == .arena_put) {
                try adapter.send(writer, options.max_payload, answer(meta), result);
            } else {
                try adapter.sendTransactionAnswer(writer, options, answer(meta), .{ .success = result });
            }
            try writer.flush();
            transport = .{ .sent = number, .seen = meta.seen };
        }
    }

    const LiveWatch = struct {
        registry: *session.Registry,
        token: session.Token,
        base: ?tx.Policy,
        lost: *const std.atomic.Value(bool),

        fn allow(ptr: *anyopaque, id: t.Id, q: t.Request) bool {
            const self: *LiveWatch = @ptrCast(@alignCast(ptr));
            if (self.lost.load(.acquire)) return false;
            self.registry.admit(self.token) catch return false;
            if (self.base) |policy| return policy.allow(policy.context, id, q);
            return true;
        }
    };

    fn execute(self: *Core, token: session.Token, access: tx.Access, msg: *const adapter.Message, pending: *Admission, discovered: *bool) ![]u8 {
        if (msg.metadata.operation == .arena_put) {
            if (!discovered.*) return error.DescribeRequired;
            var raw = payload.Reader.init(msg.payload);
            const bytes = try raw.bytes();
            try raw.finish();
            const out = try self.store.a.alloc(u8, 38);
            errdefer self.store.a.free(out);
            @memset(out[0..4], 0);
            out[4..38].* = try self.store.stage(access, bytes);
            return out;
        }
        if (msg.transaction != .request) return error.UnknownOperation;
        const q = msg.transaction.request;
        if (!discovered.*) {
            if (q != .describe) return error.DescribeRequired;
            for (q.describe.required) |name| {
                if (std.mem.eql(u8, name, "atomic-commit")) break;
            } else return error.DescribeRequired;
        }
        // A sleeping watcher has no claim on the sole writer.
        var caller = access;
        var guard = LiveWatch{ .registry = &self.registry, .token = token, .base = access.policy, .lost = &pending.connection.lost };
        if (q == .watch) {
            pending.yieldTurn(.watch);
            caller.policy = .{ .context = &guard, .allow = LiveWatch.allow };
        }
        const raw = try dispatch(self.store.a, self.store, caller, msg.payload);
        if (q == .describe) discovered.* = true;
        return raw;
    }

    const greeting_metadata: frame.Metadata = .{ .kind = .request, .operation = .hello, .number = 0 };

    fn handshake(self: *Core, stream: Io.net.Stream, access: tx.Access, reader: *Io.Reader, writer: *Io.Writer) !?session.Token {
        const recv = (adapter.receive(self.store.a, reader, .{ .kind = .request, .order = .hello, .max_payload = 40 }) catch |err| switch (err) {
            error.Malformed, error.HelloExpected, error.VersionUnsupported, error.RequestTooLarge => {
                try refuse(writer, greeting_metadata, err);
                return null;
            },
            else => return err,
        }) orelse return null;
        if (recv == .refusal) {
            try refuse(writer, recv.refusal.metadata, recv.refusal.reason);
            return null;
        }
        var msg = recv.message;
        defer msg.deinit();
        const hello = try session.Hello.parse(msg.payload);
        _ = self.store.describe(access, .{ .scope = access.scope }) catch |err| {
            if (err == error.OutcomeUnknown) {
                self.fence();
                return err;
            }
            try refuse(writer, msg.metadata, err);
            return null;
        };
        const enrolled = blk: {
            try self.lock.lock(self.store.io);
            defer self.lock.unlock(self.store.io);
            if (self.fenced) return error.OutcomeUnknown;
            _ = self.scheduler.principalUsage(access.client, .control) catch break :blk false;
            break :blk true;
        };
        if (!enrolled) {
            try refuse(writer, msg.metadata, error.AccessDenied);
            return null;
        }
        const token = self.registry.attach(stream, access, hello) catch |err| {
            if (err == error.OutcomeUnknown) {
                self.fence();
                return err;
            }
            try refuse(writer, msg.metadata, err);
            return null;
        };
        errdefer self.detach(token, false) catch {};
        if (hello.resume_id) {
            self.wakeQueue();
            self.store.policyChanged();
        }
        const b = try session.welcome(self.store.a, self.node, access.scope.store_id, self.store.life);
        defer self.store.a.free(b);
        try adapter.send(writer, options.max_payload, answer(msg.metadata), b);
        try writer.flush();
        return token;
    }
};

/// Bounded by Core's connection slots. No socket data is read here. Closing
/// the cancel pipe's writer wakes the event wait before joining the thread.
const Monitor = struct {
    core: *Core,
    stream: Io.net.Stream,
    cancel_read: std.posix.fd_t,
    cancel_write: ?std.posix.fd_t,
    lost: std.atomic.Value(bool) = .init(false),

    fn init(core: *Core, stream: Io.net.Stream) !Monitor {
        var fds: [2]std.posix.fd_t = undefined;
        if (std.c.pipe(&fds) != 0) return error.MonitorUnavailable;
        errdefer {
            _ = std.c.close(fds[0]);
            _ = std.c.close(fds[1]);
        }
        for (fds) |fd| {
            if (std.c.fcntl(fd, std.posix.F.SETFD, @as(c_int, std.posix.FD_CLOEXEC)) < 0)
                return error.MonitorUnavailable;
        }
        return .{ .core = core, .stream = stream, .cancel_read = fds[0], .cancel_write = fds[1] };
    }

    fn cancel(self: *Monitor) void {
        if (self.cancel_write) |fd| _ = std.c.close(fd);
        self.cancel_write = null;
    }

    fn close(self: *Monitor) void {
        self.cancel();
        _ = std.c.close(self.cancel_read);
    }

    fn join(self: *Monitor, thread: std.Thread) void {
        self.cancel();
        thread.join();
    }

    fn run(self: *Monitor) void {
        const disconnected = self.wait() catch true;
        if (!disconnected) return;
        self.lost.store(true, .release);
        self.stream.shutdown(self.core.store.io, .recv) catch {};
        self.core.wakeQueue();
        self.core.store.policyChanged();
    }

    fn wait(self: *const Monitor) !bool {
        const peer = self.stream.socket.handle;
        switch (builtin.os.tag) {
            .macos, .freebsd, .openbsd, .netbsd, .dragonfly => return waitKqueue(peer, self.cancel_read),
            else => {
                const poll = std.posix.POLL;
                // POLLRDHUP is Linux-specific and is absent from Zig's POLL
                // constants. POLLHUP/ERR/NVAL are reported without a mask.
                const read_hangup: i16 = if (builtin.os.tag == .linux) 0x2000 else 0;
                var fds = [_]std.posix.pollfd{
                    .{ .fd = peer, .events = read_hangup, .revents = 0 },
                    .{ .fd = self.cancel_read, .events = poll.IN, .revents = 0 },
                };
                _ = try std.posix.poll(&fds, -1);
                return fds[1].revents == 0;
            },
        }
    }

    fn waitKqueue(peer: std.posix.fd_t, cancel_read: std.posix.fd_t) !bool {
        const kq = std.c.kqueue();
        if (kq < 0) return error.MonitorUnavailable;
        defer _ = std.c.close(kq);
        if (std.c.fcntl(kq, std.posix.F.SETFD, @as(c_int, std.posix.FD_CLOEXEC)) < 0)
            return error.MonitorUnavailable;
        const ev = std.c.EV;
        // EV_CLEAR preserves EOF notification without repeatedly reporting
        // unread application data on a parked request.
        const flags = ev.ADD | ev.CLEAR;
        const changes = [_]std.posix.Kevent{
            .{ .ident = @intCast(peer), .filter = std.c.EVFILT.READ, .flags = flags, .fflags = 0, .data = 0, .udata = 0 },
            .{ .ident = @intCast(cancel_read), .filter = std.c.EVFILT.READ, .flags = flags, .fflags = 0, .data = 0, .udata = 0 },
        };
        var no_events: [0]std.posix.Kevent = .{};
        while (true) {
            const rc = std.c.kevent(kq, &changes, changes.len, &no_events, 0, null);
            switch (std.c.errno(rc)) {
                .SUCCESS => break,
                .INTR => continue,
                else => return error.MonitorUnavailable,
            }
        }
        const no_changes: [0]std.posix.Kevent = .{};
        while (true) {
            var events: [2]std.posix.Kevent = undefined;
            const n = std.c.kevent(kq, &no_changes, 0, &events, events.len, null);
            switch (std.c.errno(n)) {
                .INTR => continue,
                .SUCCESS => {},
                else => return error.MonitorUnavailable,
            }
            var disconnected = false;
            for (events[0..@intCast(n)]) |event| {
                if (event.ident == @as(usize, @intCast(cancel_read))) return false;
                if (event.flags & (ev.EOF | ev.ERROR) != 0) disconnected = true;
            }
            if (disconnected) return true;
        }
    }
};
