//! Sequential same-user client for the independent transaction profile.
//! Transport numbers acknowledge replies on this connection only. Durable
//! client serials belong to the supplied RTX1 requests, across connections.
const std = @import("std");
const adapter = @import("frame_adapter.zig");
const frame = adapter.frame;
const legacy = @import("../storage/store_payload.zig");
const wire = @import("../storage/transaction_wire.zig");
const outcome = @import("../storage/transaction_outcome.zig");
const session = @import("session.zig");
const listener = @import("listener.zig");

pub const types = adapter.types;
const t = types;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const required_feature = "atomic-commit";
const max_legacy_answer = legacy.max_error_text + 4;
const outcome_generation_offset = 4 + 4 * @sizeOf(t.Id) + @sizeOf(u64) + @sizeOf(t.Digest);
pub const max_stage = t.max_request - 4;

const State = enum { fresh, ready, fenced, closed };

/// Open an authenticated local endpoint and negotiate the transaction profile.
pub fn connect(a: Allocator, io: Io, store: Io.Dir, xdg: ?[]const u8, scope: t.Scope, client_id: t.Id, resume_id: bool) !Client {
    const target = try listener.identity(store);
    const stream = try listener.connect(io, store, xdg);
    var client = Client.init(a, io, stream, scope, client_id);
    errdefer client.close();
    try client.handshake(target, resume_id);
    return client;
}

pub const Client = struct {
    allocator: Allocator,
    io: Io,
    stream: ?Io.net.Stream,
    scope: t.Scope,
    client_id: t.Id,
    life: t.Id = @splat(0),
    epoch: u64 = 0,
    opening_generation: u64 = 0,
    public_window: u64 = 0,
    request_limit: u32 = t.max_request,
    state: State = .fresh,
    seen: u64 = 0,
    read_buffer: [8192]u8 = undefined,
    read_seek: usize = 0,
    read_end: usize = 0,

    /// Takes ownership of stream. Calls are sequential and an owning client
    /// value must not be copied. Close even after a local or remote refusal.
    pub fn init(a: Allocator, io: Io, stream: Io.net.Stream, scope: t.Scope, client_id: t.Id) Client {
        return .{ .allocator = a, .io = io, .stream = stream, .scope = scope, .client_id = client_id };
    }

    pub fn close(self: *Client) void {
        if (self.stream) |stream| stream.close(self.io);
        self.stream = null;
        self.state = .closed;
    }

    fn unknown(self: *Client) error{OutcomeUnknown} {
        self.close();
        self.state = .fenced;
        return error.OutcomeUnknown;
    }

    fn requireReady(self: *const Client) !void {
        return switch (self.state) {
            .fresh => error.HandshakeRequired,
            .ready => {},
            .fenced => error.OutcomeUnknown,
            .closed => error.Closed,
        };
    }

    /// HELLO uses transport number zero. Only a successful Describe naming
    /// the required feature establishes an active transaction session.
    pub fn handshake(self: *Client, target: listener.Identity, resume_id: bool) !void {
        switch (self.state) {
            .fresh => {},
            .ready => return error.AlreadyHandshaken,
            .fenced => return error.OutcomeUnknown,
            .closed => return error.Closed,
        }
        errdefer if (self.state != .fenced) self.close();
        try listener.authenticate(self.stream.?);
        const hello: session.Hello = .{ .id = self.client_id, .resume_id = resume_id, .target = target };
        try self.sendLegacy(.hello, 0, &hello.encode(), 40);
        var welcome = try self.receive(.rural1, .hello, 0, max_legacy_answer);
        defer welcome.deinit();
        const life = try self.welcomeLife(welcome.payload);
        const request: t.Describe = .{ .scope = self.scope, .required = &.{required_feature} };
        const raw = try self.exchange(.{ .describe = request });
        defer self.allocator.free(raw);
        const profile = try describe(raw, request, life);
        self.epoch = profile.epoch;
        self.opening_generation = profile.generation;
        self.public_window = profile.public_window;
        self.request_limit = @min(profile.limit, t.max_request);
        self.life = life;
        self.state = .ready;
    }

    /// The caller owns the unwrapped success bytes and frees them with the
    /// Client allocator. Typed remote refusals retain their status.
    pub fn call(self: *Client, request: t.Request) ![]u8 {
        try self.requireReady();
        return self.exchange(request);
    }

    fn exchange(self: *Client, request: t.Request) ![]u8 {
        const number = try self.nextNumber();
        const operation: frame.Operation = @enumFromInt(@intFromEnum(std.meta.activeTag(request)));
        var buffer: [8192]u8 = undefined;
        var writer = self.stream.?.writer(self.io, &buffer);
        const request_digest: ?t.Digest = if (request == .commit or request == .checkpoint) block: {
            const raw = try wire.encode(self.allocator, request);
            defer self.allocator.free(raw);
            break :block wire.digest(raw);
        } else null;
        adapter.sendTransactionRequest(self.allocator, &writer.interface, .{
            .mode = .transaction_v1,
            .max_payload = self.request_limit,
        }, number, self.seen, request) catch |err| switch (err) {
            error.WriteFailed => return self.unknown(),
            else => return err,
        };
        writer.interface.flush() catch return self.unknown();
        var message = try self.receive(.transaction_v1, operation, number, t.max_credit + 4);
        defer message.deinit();
        const raw = message.transaction.answer.success;
        self.verifyAnswer(request, request_digest, raw) catch return self.unknown();
        const owned = self.allocator.dupe(u8, raw) catch return self.unknown();
        self.seen = number;
        return owned;
    }

    /// Stage a small immutable blob. Use a separate bulk transport for larger
    /// bodies. A stage is not a transaction and does not use a client serial.
    pub fn stage(self: *Client, bytes: []const u8) !t.Hash {
        try self.requireReady();
        if (self.request_limit < 4 or bytes.len > self.request_limit - 4) return error.RequestTooLarge;
        const number = try self.nextNumber();
        const raw = try self.allocator.alloc(u8, 4 + bytes.len);
        defer self.allocator.free(raw);
        std.mem.writeInt(u32, raw[0..4], @intCast(bytes.len), .little);
        @memcpy(raw[4..], bytes);
        try self.sendLegacy(.arena_put, number, raw, self.request_limit);
        var message = try self.receive(.transaction_v1, .arena_put, number, max_legacy_answer);
        defer message.deinit();
        const address = message.payload[4..38].*;
        var expected: t.Hash = undefined;
        expected[0..2].* = .{ 0x1e, 0x20 };
        std.crypto.hash.Blake3.hash(bytes, expected[2..34], .{});
        if (!std.mem.eql(u8, &address, &expected)) return self.unknown();
        self.seen = number;
        return address;
    }

    /// End the transport session. On ambiguous completion the handle fences
    /// just as for every other submitted operation.
    pub fn bye(self: *Client) !void {
        try self.requireReady();
        defer if (self.state != .fenced) self.close();
        const number = try self.nextNumber();
        try self.sendLegacy(.bye, number, &.{}, self.request_limit);
        var message = try self.receive(.transaction_v1, .bye, number, max_legacy_answer);
        message.deinit();
        self.seen = number;
    }

    fn nextNumber(self: *const Client) !u64 {
        return std.math.add(u64, self.seen, 1) catch error.NumberExhausted;
    }

    fn sendLegacy(self: *Client, op: frame.Operation, number: u64, raw: []const u8, limit: u32) !void {
        var buffer: [8192]u8 = undefined;
        var writer = self.stream.?.writer(self.io, &buffer);
        adapter.send(&writer.interface, limit, .{
            .kind = .request,
            .operation = op,
            .number = number,
            .seen = self.seen,
        }, raw) catch |err| switch (err) {
            error.WriteFailed => return self.unknown(),
            else => return err,
        };
        writer.interface.flush() catch return self.unknown();
    }

    fn receive(self: *Client, mode: adapter.Mode, op: frame.Operation, number: u64, limit: u32) !adapter.Message {
        // Keep only the unread-byte offsets across calls. No Reader or
        // Writer retains a pointer into a temporary buffer or into Client.
        var reader = self.stream.?.reader(self.io, &self.read_buffer);
        reader.interface.seek = self.read_seek;
        reader.interface.end = self.read_end;
        const received = (adapter.receive(self.allocator, &reader.interface, .{
            .kind = .answer,
            .mode = mode,
            .max_payload = limit,
            .order = if (number == 0) .hello else .{ .exact = number },
            .expected_operation = op,
        }) catch return self.unknown()) orelse return self.unknown();
        self.read_seek = reader.interface.seek;
        self.read_end = reader.interface.end;
        var message = switch (received) {
            .message => |value| value,
            // A complete envelope could not be validated or stored locally.
            // It is not a usable answer to the submitted operation.
            .refusal => return self.unknown(),
        };
        if (message.metadata.code != 0) {
            defer message.deinit();
            var legacy_body = legacy.Reader.init(message.payload);
            const text = switch (message.transaction) {
                .answer => |answer| answer.refusal,
                else => legacy_body.bytes() catch unreachable,
            };
            const reason = remoteReason(text, message.metadata.code);
            switch (reason) {
                error.OutcomeUnknown, error.PublicationUnknown => return self.unknown(),
                error.ServerStopping, error.NumberOutOfOrder, error.HelloExpected, error.Replaced, error.Closed, error.RequestTooLarge, error.ClientForgotten => self.close(),
                else => {},
            }
            self.seen = number;
            return reason;
        }
        return message;
    }

    fn welcomeLife(self: *const Client, raw: []const u8) !t.Id {
        var r = legacy.Reader.init(raw);
        _ = try r.take(12); // Empty refusal text, version, reserved bytes and ABI.
        const store = (try r.id()).*;
        if (!std.mem.eql(u8, &store, &self.scope.store_id)) return error.WrongStore;
        const life = (try r.id()).*;
        if ((try r.limitedBytes(255)).len == 0) return error.Malformed;
        const newest = try r.int(u64);
        const floor = try r.int(u64);
        if (newest != 0 or floor != 0) return error.VersionUnsupported;
        return life;
    }

    fn verifyAnswer(self: *const Client, request: t.Request, digest: ?t.Digest, raw: []const u8) !void {
        if (!request.scope().eql(self.scope)) return error.Malformed;
        switch (request) {
            .describe => |q| {
                if (self.state == .ready) {
                    const profile = try describe(raw, q, self.life);
                    if (profile.epoch != self.epoch or profile.public_window != self.public_window) return error.Malformed;
                }
            },
            .commit => |q| {
                if (!std.meta.eql(q.client, self.client_id) or raw.len < outcome_generation_offset + 8) return error.Malformed;
                const generation = std.mem.readInt(u64, raw[outcome_generation_offset..][0..8], .little);
                try outcome.verify(raw, q, digest.?, generation);
            },
            .resolve => |q| {
                if (!std.meta.eql(q.client, self.client_id)) return error.Malformed;
                try verifyResolve(raw, q);
            },
            .retire => |q| {
                if (!std.meta.eql(q.client, self.client_id)) return error.Malformed;
                var r = try controlReader(raw, .retire);
                if (try r.int(u64) == 0 or try r.int(u64) != q.through) return error.Malformed;
                try r.finish();
            },
            .watch => |q| try verifyWatch(raw, q, self.life, self.public_window),
            .read_at => |q| try verifyReadAt(raw, q),
            .checkpoint => |q| {
                var r = try controlReader(raw, .checkpoint);
                const generation = std.math.add(u64, q.generation, 1) catch return error.Malformed;
                if (try r.int(u64) != generation) return error.Malformed;
                _ = try readHash(&r);
                for (0..2) |_| {
                    const slot = try r.take(@sizeOf(t.Hash));
                    if (!std.mem.allEqual(u8, slot, 0) and !validHash(slot)) return error.Malformed;
                }
                if (!std.mem.eql(u8, try r.take(@sizeOf(t.Digest)), &digest.?)) return error.Malformed;
                try r.finish();
            },
        }
    }
};

fn controlReader(raw: []const u8, op: t.Operation) !legacy.Reader {
    var r = legacy.Reader.init(raw);
    const magic = if (op == .read_at) "RTR1" else "RTP1";
    if (!std.mem.eql(u8, try r.take(4), magic) or try r.int(u16) != t.version or
        try r.int(u16) != @intFromEnum(op)) return error.Malformed;
    return r;
}

fn validHash(bytes: []const u8) bool {
    return bytes[0] == 0x1e and bytes[1] == 0x20;
}

fn readHash(r: *legacy.Reader) ![]const u8 {
    const bytes = try r.take(@sizeOf(t.Hash));
    if (!validHash(bytes)) return error.Malformed;
    return bytes;
}

fn readScope(r: *legacy.Reader) !t.Scope {
    return .{
        .store_id = (try r.id()).*,
        .tenant_id = (try r.id()).*,
        .domain_id = (try r.id()).*,
    };
}

fn verifyResolve(raw: []const u8, q: t.Resolve) !void {
    const committed = std.mem.startsWith(u8, raw, "RTO1");
    var r = if (committed) legacy.Reader.init(raw[4..]) else try controlReader(raw, .resolve);
    if (committed) {
        if (!(try readScope(&r)).eql(q.scope)) return error.Malformed;
    } else if (try r.int(u8) != 0) return error.Malformed;
    if (!std.mem.eql(u8, try r.id(), &q.client) or try r.int(u64) != q.serial or
        !std.mem.eql(u8, try r.take(@sizeOf(t.Digest)), &q.digest)) return error.Malformed;
    if (committed) {
        if (try r.int(u64) == 0) return error.Malformed;
        const count = try r.int(u32);
        if (count > t.max_facts) return error.Malformed;
        var previous: []const u8 = "";
        var remaining: u64 = t.max_facts;
        for (0..count) |_| {
            const name = try r.limitedBytes(t.max_stream);
            if (std.mem.order(u8, previous, name) != .lt) return error.Malformed;
            previous = name;
            const first = try r.int(u64);
            const last = try r.int(u64);
            if (first == 0 or last < first or last - first >= remaining) return error.Malformed;
            remaining -= (last - first) + 1;
        }
        _ = try readHash(&r);
    }
    try r.finish();
}

fn verifyWatch(raw: []const u8, q: t.Watch, life: t.Id, public_window: u64) !void {
    if (raw.len > q.credit) return error.Malformed;
    var r = try controlReader(raw, .watch);
    const tag = try r.int(u8);
    const generation = try r.int(u64);
    const same_life = std.meta.eql(q.life, life);
    const expired = q.after < t.publicFloor(generation, public_window);
    switch (tag) {
        1 => if (!same_life or generation <= q.after or expired) return error.Malformed,
        2 => if (same_life and generation >= q.after and !expired) return error.Malformed,
        3 => if (generation != 0) return error.Malformed,
        else => return error.Malformed,
    }
    try r.finish();
}

fn verifyReadAt(raw: []const u8, q: t.ReadAt) !void {
    if (raw.len > q.credit) return error.Malformed;
    var r = try controlReader(raw, .read_at);
    if (try r.int(u64) != q.generation) return error.Malformed;
    const count = try r.int(u32);
    // At least 14 bytes per row (one key byte, no address) and a cursor tag.
    if (r.remaining.len == 0 or count > (r.remaining.len - 1) / 14) return error.Malformed;
    var exact_keys = q.keys;
    if (q.prefix == null) {
        if (q.cursor) |cursor| while (exact_keys.len != 0) {
            const equal = std.mem.eql(u8, exact_keys[0], cursor);
            exact_keys = exact_keys[1..];
            if (equal) break;
        };
        if (count > exact_keys.len) return error.Malformed;
    }
    var previous = q.cursor orelse "";
    for (0..count) |i| {
        const key = try r.limitedBytes(t.max_key);
        if (std.mem.order(u8, previous, key) != .lt) return error.Malformed;
        previous = key;
        if (q.prefix) |prefix| {
            if (!std.mem.startsWith(u8, key, prefix)) return error.Malformed;
        } else if (!std.mem.eql(u8, exact_keys[i], key)) return error.Malformed;
        const generation = try r.int(u64);
        if (generation > q.generation or (generation == 0 and q.prefix != null)) return error.Malformed;
        if (try r.boolean()) {
            if (generation == 0) return error.Malformed;
            _ = try readHash(&r);
        }
    }
    const has_next = try r.boolean();
    if (has_next) {
        if (count == 0 or !std.mem.eql(u8, previous, try r.limitedBytes(t.max_key))) return error.Malformed;
    }
    if (q.prefix == null and has_next != (count < exact_keys.len)) return error.Malformed;
    try r.finish();
}

const Profile = struct { epoch: u64, generation: u64, limit: u32, public_window: u64 };

fn describe(raw: []const u8, q: t.Describe, welcome_life: t.Id) !Profile {
    var r = try controlReader(raw, .describe);
    if (!(try readScope(&r)).eql(q.scope)) return error.WrongStore;
    const life = (try r.id()).*;
    if (!std.mem.eql(u8, &life, &welcome_life)) return error.OtherLife;
    const epoch = try r.int(u64);
    const generation = try r.int(u64);
    const max_replies = try r.int(u64);
    const live_replies = try r.int(u64);
    if (epoch == 0 or max_replies == 0 or live_replies > max_replies) return error.Malformed;
    if (try r.int(u16) != t.version or q.reader_floor > t.version or q.writer_floor > t.version) return error.VersionUnsupported;
    const request_limit = try r.int(u32);
    const credit = try r.int(u32);
    if (request_limit == 0 or credit == 0) return error.Malformed;
    for (0..4) |_| if (try r.int(u16) == 0) return error.Malformed;
    if (!try r.boolean()) return error.FeatureUnsupported;

    const count = try r.int(u32);
    if (count > t.max_features) return error.Malformed;
    var previous: []const u8 = "";
    var required = q.required;
    var public_window: u64 = 0;
    for (0..count) |_| {
        const feature = try r.limitedBytes(t.max_stream);
        if (std.mem.order(u8, previous, feature) != .lt) return error.Malformed;
        if (try t.parseWindow(feature)) |n| {
            if (public_window != 0) return error.Malformed;
            public_window = n;
        }
        previous = feature;
        if (required.len != 0 and std.mem.eql(u8, feature, required[0])) required = required[1..];
    }
    try r.finish();
    if (required.len != 0) return error.FeatureUnsupported;
    return .{ .epoch = epoch, .generation = generation, .limit = request_limit, .public_window = public_window };
}

// Restrict names received from the wire to the known public refusals.
// Generic RUR1 codes cover a peer that sends a newer, unrecognized name.
const Refusals = error{
    AccessDenied,
    AccountFenced,
    AllocationClosed,
    AlreadySettled,
    AnswerTooLarge,
    BlobTooLarge,
    CasMismatch,
    ClientForgotten,
    ClientIdTaken,
    Closed,
    CompareFailed,
    ConfigurationMismatch,
    Corrupt,
    CreditTooSmall,
    DescribeRequired,
    DuplicateReservation,
    FeatureUnsupported,
    FileNotFound,
    FloorConflict,
    GenerationUnavailable,
    GenerationExpired,
    HelloExpected,
    InsufficientBalance,
    IntentConflict,
    InvalidConfig,
    InvalidOperation,
    InvalidPath,
    InvalidQuantity,
    InvalidRecord,
    InvalidState,
    Malformed,
    MissingCompare,
    NameTooLong,
    NoSpaceLeft,
    NotDir,
    NotFound,
    NumberOutOfOrder,
    OperationConflict,
    OtherLife,
    OutcomeUnknown,
    OutOfMemory,
    OutstandingObligations,
    Overflow,
    ParentMismatch,
    PathAlreadyExists,
    PeerRefused,
    Pending,
    PinConflict,
    PublicationUnknown,
    Replaced,
    ReplayFull,
    RequestInDoubt,
    RequestReused,
    RequestTooLarge,
    ReservationNotFound,
    Retired,
    SequenceGap,
    SerialGap,
    ServerMemoryFull,
    ServerStopping,
    SettlementExceedsMaximum,
    StaleEpoch,
    StaleGeneration,
    SymLinkLoop,
    TooManyAllocations,
    TooManyClients,
    TooManyRows,
    UnknownOperation,
    UnsupportedFormat,
    VersionUnsupported,
    WrongScope,
    WrongStore,
};

fn remoteReason(text: []const u8, code: u32) anyerror {
    if (code == 12) {
        if (std.mem.eql(u8, text, "ClientForgotten")) return error.ClientForgotten;
        if (std.mem.eql(u8, text, "RequestInDoubt")) return error.RequestInDoubt;
        return error.OutcomeUnknown;
    }
    inline for (@typeInfo(Refusals).error_set.?) |entry| {
        if (std.mem.eql(u8, text, entry.name)) return @field(Refusals, entry.name);
    }
    return switch (code) {
        1 => error.NotFound,
        2 => error.Immutable,
        3 => error.Malformed,
        4 => error.UnknownFork,
        5 => error.ChainBroken,
        6 => error.CompareFailed,
        7 => error.ServerMemoryFull,
        9 => error.Redacted,
        10 => error.Corrupt,
        11 => error.AccessDenied,
        else => error.RemoteRefusal,
    };
}
