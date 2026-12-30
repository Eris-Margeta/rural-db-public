//! Own the one outstanding synchronous RU-05 request and its transport number.
//! The caller serializes access, authenticates the socket, and calls
//! disconnected on loss. Keep this object at a stable address while it has
//! connection handles. Returned send views borrow the owned request bytes.
const std = @import("std");
const frame = @import("../storage/store_frame.zig");
const fields = @import("../storage/store_payload.zig");
const listener = @import("listener.zig");
const session = @import("session.zig");

pub const Id = [16]u8;
pub const Class = enum { r, i, c, k, control };

pub fn classify(op: frame.Operation) !Class {
    return switch (op) {
        .hello, .bye => .control,
        .arena_get,
        .arena_has,
        .arena_sealed_meta,
        .arena_collected,
        .map_empty,
        .map_get_sealed,
        .map_diff,
        .map_len,
        .log_durable,
        .log_read,
        .log_head,
        .get_key,
        .scan,
        .stats,
        .open_report,
        .refresh,
        .is_read_only,
        => .r,
        .arena_put,
        .arena_put_sealed,
        .arena_redact,
        .arena_import_redaction,
        .log_wait,
        .log_import,
        .barrier,
        .checkpoint,
        .snapshot,
        .reclaim_apply,
        .sync_mode,
        => .i,
        .arena_put_begin,
        .arena_put_chunk,
        .arena_put_finish,
        .arena_put_abort,
        .map_fork,
        .map_get,
        .map_list,
        .map_set,
        .map_seal,
        .map_drop,
        .map_list_entries,
        .reclaim_plan,
        => .c,
        .log_append, .log_append_soft, .cas, .cas_all => .k,
        else => error.UnknownOperation,
    };
}

pub const Welcome = struct { store: Id, life: Id, newest: u64, seen: u64 };
pub const Send = struct { metadata: frame.Metadata, payload: []const u8 };
pub const HandleKind = enum { fork, stream, scan };

/// A server-side numeric handle with the client connection that issued it.
pub const Handle = struct {
    owner: *const Pending,
    connection: u64,
    kind: HandleKind,
    server_number: u64,
};

const HandleUse = struct {
    kind: HandleKind,
    server_number: u64,
};
const State = enum { fresh, greeting, ready, offline, forgotten, closed };
const Request = struct {
    metadata: frame.Metadata,
    payload: []u8,
    class: Class,
    wait_life: ?Id,
    handle_kind: ?HandleKind,
    last_connection: u64,
    retried: bool = false,

    fn send(self: Request) Send {
        return .{ .metadata = self.metadata, .payload = self.payload };
    }
};

pub const Pending = struct {
    allocator: std.mem.Allocator,
    target: listener.Identity,
    store: Id,
    id: Id,
    life: ?Id = null,
    seen: u64 = 0,
    server_seen: u64 = 0,
    state: State = .fresh,
    greeted: bool = false,
    connection: u64 = 0,
    pending: ?Request = null,

    pub fn init(allocator: std.mem.Allocator, target: listener.Identity, store: Id, id: Id) Pending {
        return .{ .allocator = allocator, .target = target, .store = store, .id = id };
    }

    pub fn deinit(self: *Pending) void {
        self.clear();
        self.* = undefined;
    }

    fn clear(self: *Pending) void {
        if (self.pending) |request| self.allocator.free(request.payload);
        self.pending = null;
    }

    /// Build the HELLO payload for transport message zero. An interrupted
    /// WELCOME can follow a durable client enrollment, so retry with RESUME.
    pub fn hello(self: *Pending) ![40]u8 {
        switch (self.state) {
            .fresh, .offline => {},
            .forgotten => return error.ClientForgotten,
            .closed => return error.Closed,
            else => return error.HelloExpected,
        }
        const payload = (session.Hello{ .id = self.id, .target = self.target, .resume_id = self.greeted }).encode();
        self.greeted = true;
        self.state = .greeting;
        return payload;
    }

    /// The caller validates the entire WELCOME frame, payload and server
    /// credentials before asking to attach that authenticated connection.
    /// A valid new connection remains ready if this call retires an old local
    /// handle or wait with an error.
    pub fn welcome(self: *Pending, target: listener.Identity, selected: Welcome) !void {
        if (self.state != .greeting) return error.HelloExpected;
        if (!std.meta.eql(target, self.target) or !std.meta.eql(selected.store, self.store)) return error.WrongStore;
        if (selected.seen > selected.newest or selected.seen > self.seen or
            selected.seen < self.server_seen or
            selected.newest > (if (self.pending) |request| request.metadata.number else self.seen))
            return error.NumberOutOfOrder;
        self.connection = std.math.add(u64, self.connection, 1) catch return error.NumberExhausted;
        self.life = selected.life;
        self.server_seen = selected.seen;
        self.state = .ready;
        if (self.pending) |request| {
            if (request.class == .c or request.handle_kind != null) {
                self.clear();
                return unavailable(request.handle_kind orelse createdKind(request.metadata.operation));
            }
            if (request.wait_life) |life| {
                if (!std.meta.eql(selected.life, life)) {
                    self.clear();
                    return error.OtherLife;
                }
            }
        }
    }

    /// A failed or truncated exchange supplies no acknowledgment. BYE is the
    /// exception because initiating it already abandons this client identity.
    pub fn disconnected(self: *Pending) void {
        switch (self.state) {
            .greeting, .ready => self.state = .offline,
            else => return,
        }
        if (self.pending) |request| {
            if (request.metadata.operation == .bye) {
                self.clear();
                self.state = .closed;
            }
        }
    }

    /// A confirmed ClientForgotten refusal makes the old ID unsafe forever.
    /// Leave the unanswered bytes readable for host reconciliation.
    pub fn forgotten(self: *Pending) !void {
        if (self.state != .greeting) return error.HelloExpected;
        self.state = .forgotten;
        return error.ClientForgotten;
    }

    /// Explicit caller decision after a lost replay namespace or BYE. No
    /// outstanding operation is transferred to the replacement ID.
    pub fn reset(self: *Pending, id: Id) !void {
        if (self.state != .forgotten and self.state != .closed) return error.ClientActive;
        if (std.meta.eql(self.id, id)) return error.ClientIdTaken;
        self.clear();
        self.id = id;
        self.greeted = false;
        self.life = null;
        self.seen = 0;
        self.server_seen = 0;
        self.state = .fresh;
    }

    pub fn unanswered(self: *const Pending) ?Send {
        return if (self.pending) |request| request.send() else null;
    }

    fn requireReady(self: *const Pending) !void {
        switch (self.state) {
            .ready => {},
            .forgotten => return error.ClientForgotten,
            .closed => return error.Closed,
            .offline => return error.ServerGone,
            else => return error.HelloExpected,
        }
    }

    /// Wrap a number from this connection's validated result before exposing
    /// it to a caller. The numeric value alone cannot identify a live handle.
    pub fn handle(self: *const Pending, kind: HandleKind, server_number: u64) !Handle {
        try self.requireReady();
        return .{ .owner = self, .connection = self.connection, .kind = kind, .server_number = server_number };
    }

    /// Validate and own the exact bytes before returning a send view. A
    /// failed prepare uses neither a request number nor a server operation.
    pub fn begin(self: *Pending, op: frame.Operation, payload: []const u8, local: ?Handle) !Send {
        try self.requireReady();
        if (self.pending != null) return error.RequestPending;
        if (op == .hello) return error.HelloExpected;
        const class = try classify(op);
        const metadata: frame.Metadata = .{
            .operation = op,
            .kind = .request,
            .seen = self.seen,
            .number = std.math.add(u64, self.seen, 1) catch return error.NumberExhausted,
        };
        try fields.validate(metadata, payload);
        const use = handleUse(op, payload);
        if (use) |required| {
            const h = local orelse return unavailable(required.kind);
            if (h.owner != self or h.connection != self.connection or h.kind != required.kind or
                h.server_number != required.server_number) return unavailable(required.kind);
        } else if (local != null) return error.Malformed;
        const wait_life = if (op == .log_wait) payload[payload.len - 16 ..][0..16].* else null;
        if (wait_life) |life| if (!std.meta.eql(life, self.life.?)) return error.OtherLife;

        const owned = try self.allocator.dupe(u8, payload);
        self.pending = .{
            .metadata = metadata,
            .payload = owned,
            .class = class,
            .wait_life = wait_life,
            .handle_kind = if (use) |required| required.kind else null,
            .last_connection = self.connection,
        };
        return self.pending.?.send();
    }

    pub fn retry(self: *Pending) !Send {
        try self.requireReady();
        const request = if (self.pending) |*request| request else return error.NoPendingRequest;
        if (request.last_connection == self.connection) return error.RequestPending;
        request.last_connection = self.connection;
        request.retried = true;
        return request.send();
    }

    /// A complete answer, including a definite refusal, retires the pending
    /// bytes. Invalid or unmatched answers leave the request unresolved.
    pub fn complete(self: *Pending, metadata: frame.Metadata, answer: []const u8) !void {
        try self.requireReady();
        const request = self.pending orelse return error.NoPendingRequest;
        if (request.last_connection != self.connection or metadata.kind != .answer or
            metadata.number != request.metadata.number or metadata.operation != request.metadata.operation or
            metadata.seen != 0) return error.Malformed;
        try fields.validate(metadata, answer);
        var reader = fields.Reader.init(answer);
        const text = try reader.limitedBytes(fields.max_error_text);
        if (metadata.code == 3 and std.mem.eql(u8, text, "RequestReused")) {
            self.disconnected();
            return error.RequestReused;
        }
        if (metadata.code == 8 and std.mem.eql(u8, text, "ServerStopping")) {
            self.disconnected();
            if (request.class == .k and request.retried) return error.ServerGone;
            self.clear();
            return error.ServerStopping;
        }
        const bye = metadata.operation == .bye and metadata.code == 0;
        self.seen = metadata.number;
        self.clear();
        if (bye) self.state = .closed;
        if (metadata.code == 12) {
            if (std.mem.eql(u8, text, "RequestInDoubt")) return error.RequestInDoubt;
            if (std.mem.eql(u8, text, "OtherLife")) return error.OtherLife;
        }
    }
};

fn createdKind(op: frame.Operation) ?HandleKind {
    return switch (op) {
        .map_fork => .fork,
        .arena_put_begin => .stream,
        else => null,
    };
}

fn unavailable(kind: ?HandleKind) anyerror {
    return switch (kind orelse return error.ServerGone) {
        .fork => error.UnknownFork,
        .stream => error.UnknownStream,
        .scan => error.ScanChanged,
    };
}

/// Payload bounds and layout are already validated by the legacy codec.
fn handleUse(op: frame.Operation, payload: []const u8) ?HandleUse {
    const kind: HandleKind = switch (op) {
        .map_get, .map_list, .map_set, .map_seal, .map_drop, .map_list_entries => .fork,
        .arena_put_chunk, .arena_put_finish, .arena_put_abort => .stream,
        .scan => {
            const generation = std.mem.readInt(u64, payload[payload.len - 8 ..][0..8], .little);
            return if (generation == 0) null else .{ .kind = .scan, .server_number = generation };
        },
        else => return null,
    };
    return .{ .kind = kind, .server_number = std.mem.readInt(u64, payload[0..8], .little) };
}

const testing = std.testing;
const test_target: listener.Identity = .{ .device = 12, .inode = 34 };
const test_store: Id = @splat(1);
const test_client: Id = @splat(2);
const test_life: Id = @splat(3);
const next_life: Id = @splat(4);

fn greet(pending: *Pending, resumed: bool, selected: Welcome) !void {
    const bytes = try pending.hello();
    const hello = try session.Hello.parse(&bytes);
    try testing.expectEqual(pending.id, hello.id);
    try testing.expectEqual(test_target, hello.target);
    try testing.expectEqual(resumed, hello.resume_id);
    try pending.welcome(test_target, selected);
}

fn answerMeta(send: Send, code: u32) frame.Metadata {
    return .{ .operation = send.metadata.operation, .kind = .answer, .number = send.metadata.number, .code = code };
}

test "transaction legacy pending owns exact class K bytes and resumes across server life" {
    var p = Pending.init(testing.allocator, test_target, test_store, test_client);
    defer p.deinit();
    try greet(&p, false, .{ .store = test_store, .life = test_life, .seen = 0, .newest = 0 });

    const raw = "\x01\x00\x00\x00k\x01" ++ [2]u8{ 0x1e, 0x20 } ++ [1]u8{5} ** 32 ++ [2]u8{ 0x1e, 0x20 } ++ [1]u8{6} ** 32;
    var mutable = raw.*;
    const first = try p.begin(.cas, &mutable, null);
    @memset(&mutable, 0);
    try testing.expectEqualStrings(raw, first.payload);
    try testing.expectError(error.RequestPending, p.begin(.barrier, &.{}, null));
    try testing.expectError(error.RequestPending, p.retry());
    try testing.expectError(error.Malformed, p.complete(answerMeta(first, 0), "\x00"));
    p.disconnected();
    try testing.expectError(error.ServerGone, p.retry());

    try greet(&p, true, .{ .store = test_store, .life = next_life, .seen = 0, .newest = 1 });
    const retry = try p.retry();
    try testing.expectEqual(first.metadata, retry.metadata);
    try testing.expectEqualStrings(raw, retry.payload);
    try testing.expectError(error.RequestInDoubt, p.complete(answerMeta(retry, 12), "\x0e\x00\x00\x00RequestInDoubt"));
    try testing.expectEqual(@as(?Send, null), p.unanswered());
    const next = try p.begin(.barrier, &.{}, null);
    try testing.expectEqual(@as(u64, 2), next.metadata.number);
    try testing.expectEqual(@as(u64, 1), next.metadata.seen);
}

test "transaction legacy pending replays reads and idempotent writes and stops on a forgotten ID" {
    var p = Pending.init(testing.allocator, test_target, test_store, test_client);
    defer p.deinit();
    try greet(&p, false, .{ .store = test_store, .life = test_life, .seen = 0, .newest = 0 });
    for ([_]frame.Operation{ .is_read_only, .barrier }, 0..) |op, seen| {
        const first = try p.begin(op, &.{}, null);
        p.disconnected();
        try greet(&p, true, .{ .store = test_store, .life = test_life, .seen = seen, .newest = seen });
        try testing.expectEqualDeep(first, try p.retry());
        const success = if (op == .barrier) "\x00\x00\x00\x00" else "\x00\x00\x00\x00\x00";
        try p.complete(answerMeta(first, 0), success);
    }

    _ = try p.begin(.log_append_soft, "\x01\x00\x00\x00n\x01\x00\x00\x00t\x00\x00\x00\x00\x02\x00\x00\x00{}", null);
    p.disconnected();
    _ = try p.hello();
    try testing.expectError(error.ClientForgotten, p.forgotten());
    try testing.expectEqual(frame.Operation.log_append_soft, p.unanswered().?.metadata.operation);
    try testing.expectError(error.ClientForgotten, p.retry());
    try testing.expectError(error.ClientForgotten, p.hello());
    try testing.expectError(error.ClientIdTaken, p.reset(test_client));
    try p.reset(@splat(5));
    try greet(&p, false, .{ .store = test_store, .life = next_life, .seen = 0, .newest = 0 });
    const fresh = try p.begin(.barrier, &.{}, null);
    try testing.expectEqual(@as(u64, 1), fresh.metadata.number);
}

test "transaction legacy pending refuses connection-local handles and old waits locally" {
    var p = Pending.init(testing.allocator, test_target, test_store, test_client);
    defer p.deinit();
    try greet(&p, false, .{ .store = test_store, .life = test_life, .seen = 0, .newest = 0 });
    const fork = try p.handle(.fork, 7);
    const stream = try p.handle(.stream, 7);
    const scan = try p.handle(.scan, 7);
    const handle_bytes = "\x07\x00\x00\x00\x00\x00\x00\x00";
    const scan_bytes = "\x01\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00" ++ handle_bytes;
    try testing.expectError(error.UnknownFork, p.begin(.map_drop, handle_bytes, stream));
    _ = try p.begin(.map_drop, handle_bytes, fork);
    p.disconnected();
    // Even when the server keeps its life, a new connection drops handles.
    try testing.expectError(error.UnknownFork, greet(&p, true, .{ .store = test_store, .life = test_life, .seen = 0, .newest = 1 }));
    try testing.expectError(error.NoPendingRequest, p.retry());
    try testing.expectError(error.UnknownFork, p.begin(.map_drop, handle_bytes, fork));
    try testing.expectError(error.UnknownStream, p.begin(.arena_put_abort, handle_bytes, stream));
    try testing.expectError(error.ScanChanged, p.begin(.scan, scan_bytes, scan));

    const wait = "\x01\x00\x00\x00n\x01\x00\x00\x00\x00\x00\x00\x00" ++ test_life;
    const valid = try p.begin(.log_wait, wait, null);
    try testing.expectEqual(@as(u64, 1), valid.metadata.number);
    p.disconnected();
    try testing.expectError(error.OtherLife, greet(&p, true, .{ .store = test_store, .life = next_life, .seen = 0, .newest = 0 }));
    try testing.expectError(error.NoPendingRequest, p.retry());
    try testing.expectError(error.OtherLife, p.begin(.log_wait, wait, null));
}

test "transaction legacy pending validates WELCOME, handles stopping and treats BYE as terminal" {
    var p = Pending.init(testing.allocator, test_target, test_store, test_client);
    defer p.deinit();
    _ = try p.hello();
    try testing.expectError(error.HelloExpected, p.hello());
    p.disconnected(); // A HELLO enrollment may already be durable.
    const resumed = try p.hello();
    try testing.expect((try session.Hello.parse(&resumed)).resume_id);
    const good: Welcome = .{ .store = test_store, .life = test_life, .seen = 0, .newest = 0 };
    try testing.expectError(error.WrongStore, p.welcome(.{ .device = 13, .inode = 34 }, good));
    var other = good;
    other.store[0] ^= 1;
    try testing.expectError(error.WrongStore, p.welcome(test_target, other));
    other = good;
    other.newest = 1;
    try testing.expectError(error.NumberOutOfOrder, p.welcome(test_target, other));
    try p.welcome(test_target, good);
    const stopping = try p.begin(.barrier, &.{}, null);
    try testing.expectError(error.ServerStopping, p.complete(answerMeta(stopping, 8), "\x0e\x00\x00\x00ServerStopping"));
    try testing.expectEqual(@as(?Send, null), p.unanswered());
    try greet(&p, true, good);
    const bye = try p.begin(.bye, &.{}, null);
    try p.complete(answerMeta(bye, 0), "\x00\x00\x00\x00");
    try testing.expectError(error.Closed, p.hello());
    try testing.expectError(error.Closed, p.retry());
    try p.reset(@splat(5));
    try greet(&p, false, good);
    _ = try p.begin(.bye, &.{}, null);
    p.disconnected();
    try testing.expectError(error.Closed, p.hello());
}

test "transaction legacy pending allocation failure does not consume a number" {
    var fail = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    var p = Pending.init(fail.allocator(), test_target, test_store, test_client);
    defer p.deinit();
    try greet(&p, false, .{ .store = test_store, .life = test_life, .seen = 0, .newest = 0 });
    try testing.expectError(error.OutOfMemory, p.begin(.log_head, "\x01\x00\x00\x00n", null));
    try testing.expectEqual(@as(?Send, null), p.unanswered());
    try testing.expectEqual(@as(u64, 1), (try p.begin(.barrier, &.{}, null)).metadata.number);
}

test "transaction legacy pending cannot resume an explicitly rejected fresh client ID" {
    var p = Pending.init(testing.allocator, test_target, test_store, test_client);
    defer p.deinit();
    const hello = try p.hello();
    try testing.expect(!(try session.Hello.parse(&hello)).resume_id);
    // The transport surfaces ClientIdTaken and fences that ID on the tracker.
    try testing.expectError(error.ClientForgotten, p.forgotten());
    p.disconnected();
    try testing.expectError(error.ClientForgotten, p.hello());
    try testing.expectError(error.ClientIdTaken, p.reset(test_client));

    inline for (@typeInfo(frame.Operation).@"enum".fields) |field| {
        _ = try classify(@enumFromInt(field.value));
    }
    try testing.expectError(error.UnknownOperation, classify(@enumFromInt(0x100)));
}
test "transaction legacy pending cannot retire a lost K outcome on a stopping retry or digest conflict" {
    var p = Pending.init(testing.allocator, test_target, test_store, test_client);
    defer p.deinit();
    try greet(&p, false, .{ .store = test_store, .life = test_life, .seen = 0, .newest = 0 });
    const raw = "\x01\x00\x00\x00k\x01" ++ [2]u8{ 0x1e, 0x20 } ++ [1]u8{5} ** 32 ++ [2]u8{ 0x1e, 0x20 } ++ [1]u8{6} ** 32;
    _ = try p.begin(.cas, raw, null);
    p.disconnected();
    const known: Welcome = .{ .store = test_store, .life = next_life, .seen = 0, .newest = 1 };
    try greet(&p, true, known);
    const resumed = try p.retry();
    try testing.expectError(error.ServerGone, p.complete(answerMeta(resumed, 8), "\x0e\x00\x00\x00ServerStopping"));
    try testing.expectEqualStrings(raw, p.unanswered().?.payload);
    try testing.expectEqual(0, p.seen);
    try greet(&p, true, known);
    const repeated = try p.retry();
    try testing.expectError(error.RequestReused, p.complete(answerMeta(repeated, 3), "\x0d\x00\x00\x00RequestReused"));
    try testing.expectEqualStrings(raw, p.unanswered().?.payload);
    try testing.expectEqual(0, p.seen);
}
