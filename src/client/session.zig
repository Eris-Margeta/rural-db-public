//! Owned runtime identity and bounded request preparation for every local client.
const std = @import("std");
const connection = @import("connection.zig");
const client = @import("client.zig");
const framing = @import("../mcp/framing.zig");
const wire = @import("../product/wire.zig");

pub const Principal = enum { owner, fixture_a, fixture_b };

pub const Prepared = struct {
    body: []u8,
    request_id: [32]u8,

    pub fn deinit(self: *Prepared, allocator: std.mem.Allocator) void {
        allocator.free(self.body);
        self.* = undefined;
    }
};

pub const Session = struct {
    descriptor: @import("../service/runtime.zig").Descriptor,
    token: [64]u8,

    /// Copies every retained byte; no directory handle, path or arena escapes.
    pub fn load(allocator: std.mem.Allocator, io: std.Io, directory: []const u8) !Session {
        return loadPrincipal(allocator, io, directory, .owner);
    }

    pub fn loadPrincipal(allocator: std.mem.Allocator, io: std.Io, directory: []const u8, principal: Principal) !Session {
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const dir = try std.Io.Dir.cwd().openDir(io, directory, .{});
        defer dir.close(io);
        const bytes = dir.readFileAlloc(io, "runtime.json", a, .limited(8193)) catch |err| switch (err) {
            error.StreamTooLong => return error.DescriptorTooLarge,
            else => return err,
        };
        if (bytes.len > 8192) return error.DescriptorTooLarge;
        const Descriptor = struct { protocol: []const u8, endpoint_port: u16, store_id: []const u8, session_id: []const u8, owner_token_file: []const u8, ready: bool = true };
        const descriptor = try std.json.parseFromSliceLeaky(Descriptor, a, bytes, .{ .duplicate_field_behavior = .@"error", .allocate = .alloc_always });
        try wire.protocolMatches(descriptor.protocol);
        if (descriptor.endpoint_port == 0 or !std.mem.eql(u8, descriptor.owner_token_file, "runtime-owner-token")) return error.InvalidDescriptor;
        if (!descriptor.ready) return error.ServiceNotReady;
        const store = try wire.parseRequestId(descriptor.store_id);
        const session = try wire.parseRequestId(descriptor.session_id);
        const token_name = switch (principal) {
            .owner => "runtime-owner-token",
            .fixture_a => "runtime-fixture-a-token",
            .fixture_b => "runtime-fixture-b-token",
        };
        const file = dir.openFile(io, token_name, .{ .follow_symlinks = false, .allow_directory = false }) catch |err| switch (err) {
            error.FileNotFound => return err,
            else => return error.InvalidCredential,
        };
        defer file.close(io);
        const before = try file.stat(io);
        @import("../storage/backup.zig").validateFileStat(before) catch return error.InvalidCredential;
        if (before.size != 64) return error.InvalidCredential;
        var token_bytes: [65]u8 = undefined;
        const count = try file.readPositionalAll(io, &token_bytes, 0);
        const after = try file.stat(io);
        @import("../storage/backup.zig").validateFileStat(after) catch return error.InvalidCredential;
        if (after.size != before.size) return error.InvalidCredential;
        const token = token_bytes[0..count];
        if (token.len != 64) return error.InvalidCredential;
        for (token) |byte| if (!(std.ascii.isDigit(byte) or (byte >= 'a' and byte <= 'f'))) return error.InvalidCredential;
        return .{ .descriptor = .{ .endpoint_port = descriptor.endpoint_port, .store_id = store, .session_id = session, .owner_token_file = "runtime-owner-token", .ready = descriptor.ready }, .token = token[0..64].* };
    }

    /// Capture once while loading an async snapshot, before creating a new intent.
    /// This authenticated exchange never retries, refreshes or retags pending work.
    pub fn currentReceiptEpoch(self: *const Session, allocator: std.mem.Allocator, io: std.Io) !u64 {
        var response = try self.sendBounded(allocator, io, .status, "{}", 3000, 8192);
        defer response.deinit();
        return self.receiptEpochFromStatus(&response);
    }

    /// The response must come from this Session's authenticated status exchange.
    pub fn receiptEpochFromStatus(self: *const Session, response: *const client.Response) !u64 {
        if (!response.ok) return error.ServiceRejected;
        const result = response.parsed.value.object.get("result") orelse return error.InvalidResponse;
        if (result != .object) return error.InvalidResponse;
        const store = result.object.get("store_id") orelse return error.InvalidResponse;
        const epoch = result.object.get("receipt_epoch") orelse return error.InvalidResponse;
        if (store != .string or epoch != .string) return error.InvalidResponse;
        const decoded_store = try wire.parseRequestId(store.string);
        if (!std.mem.eql(u8, &decoded_store, &self.descriptor.store_id)) return error.StoreMismatch;
        const decoded_epoch = try wire.parseDecimal(epoch.string);
        if (decoded_epoch == 0) return error.InvalidReceiptEpoch;
        return decoded_epoch;
    }

    /// Only the final body uses caller-owned storage. Raw bytes remain unchanged.
    pub fn prepare(self: *const Session, allocator: std.mem.Allocator, route: connection.Route, raw: []const u8) !Prepared {
        if (raw.len > 1024 * 1024) return error.RequestTooLarge;
        var arena = std.heap.ArenaAllocator.init(allocator);
        defer arena.deinit();
        const a = arena.allocator();
        try framing.preflight(a, raw, .{ .max_message_bytes = 1024 * 1024, .max_depth = 16, .max_fields = 4096, .max_values = 8192, .max_value_bytes = 64 * 1024 });
        var parsed = try std.json.parseFromSliceLeaky(std.json.Value, a, raw, .{ .duplicate_field_behavior = .@"error", .allocate = .alloc_always, .parse_numbers = false });
        if (parsed != .object) return error.InvalidRequest;
        var expected: [32]u8 = .{'0'} ** 32;
        const store = std.fmt.bytesToHex(self.descriptor.store_id, .lower);
        const session = std.fmt.bytesToHex(self.descriptor.session_id, .lower);
        if (route != .status or parsed.object.count() != 0) {
            const identity = parsed.object.get("request_id") orelse return error.InvalidRequest;
            if (identity != .string) return error.InvalidRequest;
            try client.validateRequestId(identity.string);
            expected = identity.string[0..32].*;
            try bind(a, &parsed.object, "store_id", &store);
            try bind(a, &parsed.object, "session_id", &session);
        }
        return .{ .body = try std.json.Stringify.valueAlloc(allocator, parsed, .{}), .request_id = expected };
    }

    /// One exchange, no automatic retry or descriptor refresh. Response owns data.
    pub fn send(self: *const Session, allocator: std.mem.Allocator, io: std.Io, route: connection.Route, raw: []const u8, timeout_ms: u32) !client.Response {
        return self.sendBounded(allocator, io, route, raw, timeout_ms, client.max_response_bytes);
    }

    /// Own one bounded connection and a copy of this runtime identity. Calls
    /// remain serial; reconnect and logical retries are explicit caller choices.
    pub fn connect(self: *const Session, allocator: std.mem.Allocator, io: std.Io, timeout_ms: u32) !Persistent {
        const endpoint = self.remote();
        var identity = self.*;
        identity.descriptor.owner_token_file = "runtime-owner-token";
        return .{ .identity = identity, .transport = try connection.Session.openTimed(allocator, io, endpoint, timeout_ms) };
    }

    fn remote(self: *const Session) connection.Connection {
        var descriptor = self.descriptor;
        descriptor.owner_token_file = "runtime-owner-token";
        return .{ .descriptor = descriptor, .expected_store = self.descriptor.store_id, .expected_session = self.descriptor.session_id, .bearer_token = &self.token };
    }

    /// Narrow per-operation body limit, checked before allocating JSON objects.
    /// The transport still bounds its temporary wire buffer to 1 MiB plus headers.
    pub fn sendBounded(self: *const Session, allocator: std.mem.Allocator, io: std.Io, route: connection.Route, raw: []const u8, timeout_ms: u32, max_response_bytes: usize) !client.Response {
        if (max_response_bytes == 0 or max_response_bytes > client.max_response_bytes) return error.InvalidResponseLimit;
        var prepared = try self.prepare(allocator, route, raw);
        defer prepared.deinit(allocator);
        const bytes = try self.remote().send(allocator, io, route, prepared.body, timeout_ms);
        defer allocator.free(bytes);
        if (bytes.len > max_response_bytes) return error.ResponseTooLarge;
        return client.decode(allocator, bytes, &prepared.request_id);
    }
};

/// Single-owner, nonconcurrent product connection. Identity binding, reply
/// validation and body limits are identical to the one-shot client. No retry
/// occurs after a transport or decoding failure; inspect the original receipt
/// with the same logical identity on an explicitly opened replacement session.
pub const Persistent = struct {
    identity: Session,
    transport: connection.Session,

    pub fn close(self: *Persistent) void {
        self.transport.close();
        std.crypto.secureZero(u8, &self.identity.token);
    }

    pub fn send(self: *Persistent, allocator: std.mem.Allocator, route: connection.Route, raw: []const u8, timeout_ms: u32) !client.Response {
        return self.sendBounded(allocator, route, raw, timeout_ms, client.max_response_bytes);
    }

    pub fn sendBounded(self: *Persistent, allocator: std.mem.Allocator, route: connection.Route, raw: []const u8, timeout_ms: u32, max_response_bytes: usize) !client.Response {
        if (self.transport.closed) return error.Closed;
        if (max_response_bytes == 0 or max_response_bytes > client.max_response_bytes) return error.InvalidResponseLimit;
        var prepared = try self.identity.prepare(allocator, route, raw);
        defer prepared.deinit(allocator);
        errdefer self.close();
        const bytes = try self.transport.send(allocator, route, prepared.body, timeout_ms);
        defer allocator.free(bytes);
        if (bytes.len > max_response_bytes) return error.ResponseTooLarge;
        return client.decode(allocator, bytes, &prepared.request_id);
    }
};

fn bind(a: std.mem.Allocator, object: *std.json.ObjectMap, name: []const u8, expected: []const u8) !void {
    if (object.get(name)) |value| {
        if (value != .string or !std.mem.eql(u8, value.string, expected)) return error.RuntimeIdentityMismatch;
    } else try object.put(a, name, .{ .string = expected });
}
