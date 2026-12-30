//! Synchronous RU-05 client. One owner serializes calls, reconnection and
//! disposal. A pending request stays in memory across transport failures.
//! Never copy a live client. A scan cursor borrows its client's address.
const std = @import("std");
const adapter = @import("frame_adapter.zig");
const frame = adapter.frame;
const fields = @import("../storage/store_payload.zig");
const receipts = @import("../storage/receipt_log.zig");
const pending = @import("legacy_pending.zig");
const handles = @import("legacy_handles.zig");
const listener = @import("listener.zig");
const Io = std.Io;
const cas_mismatch = 6;
pub const Id = pending.Id;
pub const Operation = frame.Operation;
pub const Cursor = pending.Handle;

pub const Answer = struct {
    message: adapter.Message,
    cursor: ?Cursor = null,

    pub fn code(self: Answer) u32 {
        return self.message.metadata.code;
    }
    pub fn reason(self: Answer) []const u8 {
        const n = std.mem.readInt(u32, self.message.payload[0..4], .little);
        return self.message.payload[4..][0..n];
    }
    pub fn result(self: Answer) []const u8 {
        return self.message.payload[4 + self.reason().len ..];
    }
    pub fn deinit(self: *Answer) void {
        self.message.deinit();
        self.* = undefined;
    }
};

pub const Client = struct {
    io: Io,
    slot: pending.Pending,
    stream: ?Io.net.Stream = null,
    ids: handles.Handles = .{},
    read_buffer: [8192]u8 = undefined,
    seek: usize = 0,
    end: usize = 0,
    credit: u32 = 0,

    /// Supply a fresh random client ID, expected store ID and held directory.
    pub fn init(a: std.mem.Allocator, io: Io, dir: Io.Dir, store: Id, id: Id) !Client {
        return .{ .io = io, .slot = pending.Pending.init(a, try listener.identity(dir), store, id) };
    }

    pub fn deinit(self: *Client) void {
        self.disconnect();
        self.slot.deinit();
        self.* = undefined;
    }

    pub fn disconnect(self: *Client) void {
        if (self.stream) |stream| stream.close(self.io);
        self.stream = null;
        self.ids.reset();
        self.seek = 0;
        self.end = 0;
        self.slot.disconnected();
    }

    pub fn connect(self: *Client, dir: Io.Dir, xdg: ?[]const u8) !void {
        if (self.stream != null) return error.AlreadyConnected;
        if (!std.meta.eql(self.slot.target, try listener.identity(dir))) return error.WrongStore;
        return self.attach(try listener.connect(self.io, dir, xdg));
    }

    /// Takes ownership of stream, including on failure. If a valid new
    /// session invalidates a prior handle or wait, report its local error
    /// but leave the authenticated connection available for the next call.
    pub fn attach(self: *Client, stream: Io.net.Stream) !void {
        if (self.stream != null) {
            stream.close(self.io);
            return error.AlreadyConnected;
        }
        self.stream = stream;
        var ready = false;
        errdefer if (!ready) self.disconnect();
        try listener.authenticate(stream);
        const hello = try self.slot.hello();
        var msg = try self.exchange(.{ .metadata = .{ .kind = .request, .operation = .hello, .number = 0 }, .payload = &hello }, fields.max_error_text + 4);
        defer msg.deinit();
        var r = fields.Reader.init(msg.payload);
        const reason = try r.limitedBytes(fields.max_error_text);
        if (msg.metadata.code != 0) {
            if (msg.metadata.code == 12 and std.mem.eql(u8, reason, "ClientForgotten")) return self.slot.forgotten();
            if (msg.metadata.code == 11 and std.mem.eql(u8, reason, "ClientIdTaken")) {
                self.slot.forgotten() catch {};
                return error.ClientIdTaken;
            }
            if (std.mem.eql(u8, reason, "WrongStore")) return error.WrongStore;
            if (std.mem.eql(u8, reason, "TooManyClients")) return error.TooManyClients;
            if (std.mem.eql(u8, reason, "VersionUnsupported")) return error.VersionUnsupported;
            return error.HandshakeRefused;
        }
        _ = try r.take(4);
        if (try r.int(u32) != 0x00010009) return error.VersionUnsupported;
        const store = (try r.id()).*;
        const life = (try r.id()).*;
        if ((try r.limitedBytes(255)).len == 0) return error.Malformed;
        const newest = try r.int(u64);
        const seen = try r.int(u64);
        _ = try r.int(u32);
        self.credit = @min(try r.int(u32), frame.max_message_payload);
        _ = try r.int(u32);
        try r.finish();
        self.slot.welcome(self.slot.target, .{ .store = store, .life = life, .newest = newest, .seen = seen }) catch |err| {
            switch (err) {
                error.UnknownFork, error.UnknownStream, error.ScanChanged, error.ServerGone, error.OtherLife => ready = true,
                else => {},
            }
            return err;
        };
    }

    fn exchange(self: *Client, item: pending.Send, limit: u32) !adapter.Message {
        const stream = self.stream orelse return error.ServerGone;
        var buffer: [8192]u8 = undefined;
        var writer = stream.writer(self.io, &buffer);
        try adapter.send(&writer.interface, frame.max_message_payload, item.metadata, item.payload);
        try writer.interface.flush();
        var reader = stream.reader(self.io, &self.read_buffer);
        reader.interface.seek = self.seek;
        reader.interface.end = self.end;
        const received = (try adapter.receive(self.slot.allocator, &reader.interface, .{
            .kind = .answer,
            .expected_operation = item.metadata.operation,
            .order = if (item.metadata.number == 0) .hello else .{ .exact = item.metadata.number },
            .max_payload = limit,
        })) orelse return error.ServerGone;
        self.seek = reader.interface.seek;
        self.end = reader.interface.end;
        return switch (received) {
            .message => |value| value,
            .refusal => |failure| failure.reason,
        };
    }

    /// Reissue only the same unanswered bytes after a successful RESUME.
    pub fn retry(self: *Client) !Answer {
        return self.send(try self.slot.retry(), null);
    }

    pub fn call(self: *Client, op: Operation, payload: []const u8) !Answer {
        return self.begin(op, payload, null);
    }

    /// Upload as one idempotent request when it fits. Larger values use
    /// at most one chunk of client scratch plus the current pending bytes.
    /// A broken stream never resumes from an unverified partial offset.
    pub fn put(self: *Client, value: []const u8) !Answer {
        if (value.len > fields.max_blob_bytes) return error.RequestTooLarge;
        if (self.stream == null) return error.ServerGone;
        if (self.credit < 13) return error.RequestTooLarge;
        const a = self.slot.allocator;
        if (value.len + 4 <= self.credit) {
            const body = try a.alloc(u8, 4 + value.len);
            defer a.free(body);
            std.mem.writeInt(u32, body[0..4], @intCast(value.len), .little);
            @memcpy(body[4..], value);
            return self.call(.arena_put, body);
        }
        const scratch = try a.alloc(u8, @min(self.credit, frame.max_frame_payload));
        defer a.free(scratch);
        var start = try self.call(.arena_put_begin, "");
        if (start.code() != 0) return start;
        const token = start.result()[0..8].*;
        start.deinit();
        @memcpy(scratch[0..8], &token);
        var offset: usize = 0;
        while (offset < value.len) {
            const n = @min(value.len - offset, scratch.len - 12);
            std.mem.writeInt(u32, scratch[8..12], @intCast(n), .little);
            @memcpy(scratch[12..][0..n], value[offset..][0..n]);
            var chunk = self.call(.arena_put_chunk, scratch[0 .. n + 12]) catch |err| {
                self.discard(&token);
                return err;
            };
            if (chunk.code() != 0) {
                self.discard(&token);
                return chunk;
            }
            chunk.deinit();
            offset += n;
        }
        return self.call(.arena_put_finish, &token) catch |err| {
            self.discard(&token);
            return err;
        };
    }

    fn discard(self: *Client, token: *const [8]u8) void {
        if (self.stream == null) return;
        var answer = self.call(.arena_put_abort, token) catch return self.disconnect();
        defer answer.deinit();
        if (answer.code() != 0) self.disconnect();
    }

    pub fn nextPage(self: *Client, payload: []const u8, cursor: Cursor) !Answer {
        return self.begin(.scan, payload, cursor);
    }

    /// Resolve relative paths in the caller's working directory before
    /// sending anything to a server with its own process environment.
    pub fn snapshot(self: *Client, path: []const u8, base: ?[]const u8) !Answer {
        var packet: [8204]u8 = undefined;
        return self.call(.snapshot, try self.snapshotPacket(path, base, &packet));
    }

    pub fn snapshotPacket(self: *Client, path: []const u8, base: ?[]const u8, packet: *[8204]u8) ![]const u8 {
        const a = self.slot.allocator;
        var scratch: [4096]u8 = undefined;
        const cwd = scratch[0..try std.process.currentPath(self.io, &scratch)];
        var w = Io.Writer.fixed(packet);
        for ([_]?[]const u8{ path, base }) |entry| {
            if (entry) |raw| {
                if (raw.len == 0 or raw.len > 4096 or std.mem.indexOfScalar(u8, raw, 0) != null) return error.InvalidPath;
                const full = if (std.fs.path.isAbsolute(raw)) try a.dupe(u8, raw) else try std.fs.path.join(a, &.{ cwd, raw });
                defer a.free(full);
                if (full.len > 4096) return error.InvalidPath;
                try w.writeInt(u32, @intCast(full.len), .little);
                try w.writeAll(full);
            } else try w.writeInt(u32, 0, .little);
        }
        try w.writeInt(u32, @intFromBool(base != null), .little);
        return w.buffered();
    }

    fn begin(self: *Client, op: Operation, payload: []const u8, cursor: ?Cursor) !Answer {
        if (self.stream == null) return switch (self.slot.state) {
            .closed => error.Closed,
            .forgotten => error.ClientForgotten,
            else => error.ServerGone,
        };
        // The client has at most one synchronous request. RU-05 allows
        // this sole message to exceed the ordinary aggregate credit.
        if (payload.len > frame.max_message_payload) return error.RequestTooLarge;
        if (creates(op)) |kind| try self.ids.checkCapacity(kind);
        if (uses(op)) |kind| {
            if (payload.len < 8) return error.Malformed;
            const local = std.mem.readInt(u64, payload[0..8], .little);
            const remote = try self.ids.get(kind, local);
            const h = try self.slot.handle(if (kind == .fork) .fork else .stream, remote);
            const item = blk: {
                const translated = try self.slot.allocator.dupe(u8, payload);
                defer self.slot.allocator.free(translated);
                std.mem.writeInt(u64, translated[0..8], remote, .little);
                break :blk try self.slot.begin(op, translated, h);
            };
            return self.send(item, local);
        }
        return self.send(try self.slot.begin(op, payload, cursor), null);
    }

    fn send(self: *Client, item: pending.Send, local: ?u64) !Answer {
        const op = item.metadata.operation;
        var msg = self.exchange(item, frame.max_message_payload) catch {
            self.disconnect();
            return error.ServerGone;
        };
        errdefer msg.deinit();
        const code = msg.metadata.code;
        const answer: Answer = .{ .message = msg };
        checkResult(item, answer) catch {
            self.disconnect();
            return error.ServerGone;
        };
        if (code != 0 and closes(answer.reason())) {
            self.disconnect();
            return error.ProtocolRefused;
        }
        self.slot.complete(msg.metadata, msg.payload) catch |err| {
            switch (err) {
                error.OtherLife, error.RequestInDoubt => {},
                else => self.disconnect(),
            }
            return err;
        };
        // Any invalid server handle after a successful response requires
        // tearing down the connection and all its dependent resources.
        errdefer self.disconnect();
        if (code == 0) {
            if (creates(op)) |kind| {
                const remote = std.mem.readInt(u64, msg.payload[4..12], .little);
                const token = try self.ids.insert(kind, remote);
                std.mem.writeInt(u64, msg.payload[4..12], token, .little);
            }
            if (op == .map_drop or op == .map_seal) _ = try self.ids.remove(.fork, local.?);
            if (op == .bye) self.disconnect();
            if (op == .scan and msg.payload[msg.payload.len - 1] == 1) {
                const generation = std.mem.readInt(u64, msg.payload[4..12], .little);
                if (generation == 0) return error.Malformed;
                return .{ .message = msg, .cursor = try self.slot.handle(.scan, generation) };
            }
        }
        // Finish always consumes the stream, even on engine failure.
        if (op == .arena_put_finish or op == .arena_put_abort) {
            if (code != 0 and (std.mem.eql(u8, answer.reason(), "ServerMemoryFull") or std.mem.eql(u8, answer.reason(), "Malformed"))) {
                // A transport refusal may precede the engine's release
                // call. The connection is the final owner of the stream.
                self.disconnect();
            } else _ = try self.ids.remove(.stream, local.?);
        }
        return answer;
    }
};

// Framing and field widths are already verified. Reject a result that
// doesn't describe this request before Pending.complete advances seen.
fn checkResult(item: pending.Send, answer: Answer) !void {
    const op = item.metadata.operation;
    if (answer.code() == cas_mismatch and op == .cas_all) {
        var request = fields.Reader.init(item.payload);
        var result = fields.Reader.init(answer.result());
        if (try result.int(u64) >= try request.swapCount()) return error.Malformed;
    }
    if (answer.code() != 0 or (op != .log_append and op != .log_append_soft)) return;

    var request = fields.Reader.init(item.payload);
    const node = try request.bytes();
    const kind = try request.bytes();
    const at = try request.bytes();
    const body = try request.bytes();
    var result = fields.Reader.init(answer.result());
    const raw = try result.bytes();
    const decoded = try receipts.decode(raw);
    const row = decoded.receipt;
    if (decoded.consumed != raw.len or row.seq == 0 or
        !std.mem.eql(u8, row.kind, kind) or !std.mem.eql(u8, row.at, at) or !std.mem.eql(u8, row.body, body) or
        !receipts.v1.verifyNext(node, row.seq - 1, row.prev, row)) return error.Malformed;
    if (op == .log_append_soft and try result.int(u64) != row.seq) return error.Malformed;
    try result.finish();
}

fn creates(op: Operation) ?handles.Kind {
    return switch (op) {
        .map_fork => .fork,
        .arena_put_begin => .stream,
        else => null,
    };
}
fn uses(op: Operation) ?handles.Kind {
    return switch (op) {
        .map_get, .map_list, .map_set, .map_seal, .map_drop, .map_list_entries => .fork,
        .arena_put_chunk, .arena_put_finish, .arena_put_abort => .stream,
        else => null,
    };
}
fn closes(text: []const u8) bool {
    for ([_][]const u8{ "HelloExpected", "NumberOutOfOrder", "VersionUnsupported", "PeerRefused", "RequestTooLarge", "WrongStore", "Replaced" }) |s| {
        if (std.mem.eql(u8, text, s)) return true;
    }
    return false;
}
