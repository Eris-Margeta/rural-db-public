//! Bounded, token-authenticated local HTTP listener. It cannot bind a public IP.
//! The supplied callback remains responsible for JSON/schema and operation limits.

const std = @import("std");
const builtin = @import("builtin");
const http = @import("http.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const max_workers = 16;
const max_origins = 8;
const max_credentials = 16;

pub const Route = enum {
    command,
    query,
    events_batch,
    status,
    changes,

    pub fn parse(path: []const u8) ?Route {
        if (std.mem.eql(u8, path, "/v1/command")) return .command;
        if (std.mem.eql(u8, path, "/v1/query")) return .query;
        if (std.mem.eql(u8, path, "/v1/events/batch")) return .events_batch;
        if (std.mem.eql(u8, path, "/v1/status")) return .status;
        if (std.mem.eql(u8, path, "/v1/changes")) return .changes;
        return null;
    }
};

/// A bounded credential registry entry. The listener copies both strings at
/// startup, so callers may discard bootstrap material once start succeeds.
pub const Credential = struct {
    token: []const u8,
    principal_id: []const u8,
    can_write: bool,
    can_control_receipts: bool = false,
};

pub const Options = struct {
    token: []const u8,
    owner_can_control_receipts: bool = false,
    /// Additional scoped credentials. `token` remains the immutable owner
    /// credential; additional credentials have explicit scopes.
    credentials: []const Credential = &.{},
    bind_host: []const u8 = "127.0.0.1",
    port: u16 = 0,
    max_connections: usize = 4,
    /// Kernel accept queue, independent of the worker count so a burst of
    /// connects queues briefly instead of being dropped as SYN pushback.
    kernel_backlog: u31 = 128,
    request_timeout_ms: u32 = 10_000,
    max_requests_per_connection: usize = 64,
    idle_timeout_ms: u32 = 1_000,
    connection_lifetime_ms: u32 = 30_000,
    http_limits: http.Limits = .{},
    max_response_bytes: usize = 1024 * 1024,
    callback_memory_bytes: usize = 4 * 1024 * 1024,
    /// Total server-owned token/origin/request/response/callback buffer bytes.
    /// Does not include I/O runtime stacks, kernel sockets, or database storage.
    max_buffer_bytes: usize = 64 * 1024 * 1024,
    /// Exact byte matches only. Absence of Origin is allowed; default denies all
    /// present Origin values. This does not enable CORS/preflight responses.
    allowed_origins: []const []const u8 = &.{},
};

pub const RequestContext = struct {
    allocator: Allocator,
    io: Io,
    body: []const u8,
    deadline: Io.Clock.Timestamp,
    route: Route,
    principal_id: []const u8,
    can_write: bool,
    can_control_receipts: bool = false,
    /// Process-local identity of the TCP connection that owns this request.
    /// Snapshot leases are capped per connection; zero is valid for direct
    /// dispatch tests that do not go through the loopback listener.
    connection_id: u64 = 0,

    /// CPU-bound callbacks must call this between bounded units of work.
    pub fn check(self: RequestContext) error{ Canceled, DeadlineExceeded }!void {
        try self.io.checkCancel();
        if (Io.Clock.Timestamp.compare(.now(self.io, self.deadline.clock), .gte, self.deadline))
            return error.DeadlineExceeded;
    }
};

pub const Response = struct {
    status: http.Status = .ok,
    /// Serialized JSON valid until the session finishes sending. Prefer the
    /// request allocator, whose whole bounded arena is reset after the session.
    body: []const u8,
    /// Explicit 429/503 admission refusal: emitted as Retry-After, and the
    /// fully read connection stays reusable like a successful response.
    retry_after_seconds: ?u32 = null,
};

pub const Handler = struct {
    context: ?*anyopaque = null,
    function: *const fn (?*anyopaque, RequestContext) anyerror!Response,
};

const WorkerBuffers = struct {
    request: []u8,
    response: []u8,
    callback: []u8,
};

pub const Server = struct {
    io: Io,
    listener: Io.net.Server,
    connections: ConnectionPool,
    worker_count: usize,
    running: std.atomic.Value(bool) = .init(false),
    active_connections: std.atomic.Value(usize) = .init(0),
    next_connection_id: std.atomic.Value(u64) = .init(1),
    closed: bool = false,

    /// Owns a copy of every startup token/origin and all per-worker buffers.
    /// The allocator and Io implementation must outlive close().
    pub fn start(allocator: Allocator, io: Io, options: Options) !Server {
        if (!std.mem.eql(u8, options.bind_host, "127.0.0.1") and !std.mem.eql(u8, options.bind_host, "localhost"))
            return error.NonLoopbackRefused;
        var connections = try ConnectionPool.init(allocator, io, options);
        errdefer connections.deinit();
        const address: Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = options.port } };
        const listener = try listenLoopback(io, address, options.kernel_backlog, options.port != 0);
        connections.endpoint_port = listener.socket.address.getPort();
        return .{ .io = io, .listener = listener, .connections = connections, .worker_count = options.max_connections };
    }

    /// Fixed-port loopback binds set SO_REUSEADDR (never SO_REUSEPORT) so an
    /// immediate restart after SIGKILL succeeds over TIME_WAIT client sockets
    /// while a second live listener still fails with AddressInUse.
    fn listenLoopback(io: Io, address: Io.net.IpAddress, backlog: u31, reuse_addr: bool) !Io.net.Server {
        if (comptime builtin.os.tag != .linux) {
            return address.listen(io, .{ .kernel_backlog = backlog });
        }
        if (!reuse_addr) {
            return address.listen(io, .{ .kernel_backlog = backlog });
        }
        const sock_res = std.posix.system.socket(std.posix.AF.INET, std.posix.SOCK.STREAM | std.posix.SOCK.CLOEXEC, 0);
        if (std.posix.errno(sock_res) != .SUCCESS) return error.SystemResources;
        const fd: std.posix.fd_t = @intCast(sock_res);
        errdefer _ = std.posix.system.close(fd);
        const one: c_int = 1;
        const opt_res = std.posix.system.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.REUSEADDR, std.mem.asBytes(&one).ptr, @sizeOf(c_int));
        if (std.posix.errno(opt_res) != .SUCCESS) return error.OptionUnsupported;
        const sin: std.posix.sockaddr.in = .{
            .port = std.mem.nativeToBig(u16, address.ip4.port),
            .addr = @bitCast(address.ip4.bytes),
        };
        const bind_res = std.posix.system.bind(fd, @ptrCast(&sin), @sizeOf(std.posix.sockaddr.in));
        switch (std.posix.errno(bind_res)) {
            .SUCCESS => {},
            .ADDRINUSE => return error.AddressInUse,
            .ACCES, .PERM => return error.AccessDenied,
            else => return error.AddressUnavailable,
        }
        const listen_res = std.posix.system.listen(fd, backlog);
        switch (std.posix.errno(listen_res)) {
            .SUCCESS => {},
            .ADDRINUSE => return error.AddressInUse,
            else => return error.SystemResources,
        }
        return .{
            .socket = .{ .handle = fd, .address = address },
            .options = if (Io.net.Server.AcceptOptions != void) .{ .mode = .stream, .protocol = null } else {},
        };
    }

    pub fn port(self: *const Server) u16 {
        return self.listener.socket.address.getPort();
    }

    /// Runs a fixed worker group. Cancel its Io future to stop and join every
    /// worker/session before close(). Concurrent calls to run are rejected.
    pub fn run(self: *Server, handler: Handler) !void {
        if (self.closed) return error.Closed;
        if (self.running.swap(true, .acq_rel)) return error.AlreadyRunning;
        defer self.running.store(false, .release);
        const Completion = union(enum) { worker: anyerror!void };
        var results: [max_workers]Completion = undefined;
        var select: Io.Select(Completion) = .init(self.io, results[0..self.worker_count]);
        defer select.cancelDiscard();
        for (0..self.worker_count) |index| try select.concurrent(.worker, workerLoop, .{ self, index, handler });
        const completion = try select.await();
        try completion.worker;
    }

    /// Call only after run returns or its future is canceled and joined.
    /// Idempotent; not safe concurrently with run/start/close.
    pub fn close(self: *Server) void {
        std.debug.assert(!self.running.load(.acquire));
        if (self.closed) return;
        self.closed = true;
        self.listener.deinit(self.io);
        self.connections.deinit();
    }

    fn workerLoop(self: *Server, index: usize, handler: Handler) !void {
        // accept only reads the listener's immutable handle/options.
        var listener = self.listener;
        while (true) {
            const stream = listener.accept(self.io) catch |err| switch (err) {
                error.ConnectionAborted => continue,
                else => return err,
            };
            defer stream.close(self.io);
            _ = self.active_connections.fetchAdd(1, .acq_rel);
            defer _ = self.active_connections.fetchSub(1, .acq_rel);
            const connection_id = self.next_connection_id.fetchAdd(1, .monotonic);
            self.connections.serveConnection(stream, &self.connections.workers[index], handler, connection_id) catch |err| switch (err) {
                error.Canceled, error.ConcurrencyUnavailable => return err,
                // A peer failure or deadline must release this slot, not take
                // down independent workers. No request bytes or tokens are logged.
                else => {},
            };
        }
    }
};

/// Run the worker connection path on a borrowed, already connected test stream.
/// options.port supplies the port expected in the HTTP Host header.
pub fn serveTestConnection(io: Io, options: Options, stream: Io.net.Stream, handler: Handler) !void {
    var connections = try ConnectionPool.init(testing.allocator, io, options);
    defer connections.deinit();
    try connections.serveConnection(stream, &connections.workers[0], handler, 1);
}

const ConnectionPool = struct {
    allocator: Allocator,
    io: Io,
    endpoint_port: u16,
    storage: []u8,
    token: []const u8,
    credentials: [max_credentials]Credential,
    credential_count: usize,
    origins: [max_origins][]const u8,
    origin_count: usize,
    workers: [max_workers]WorkerBuffers,
    limits: http.Limits,
    max_response_bytes: usize,
    timeout_ms: u32,
    max_requests_per_connection: usize,
    idle_timeout_ms: u32,
    connection_lifetime_ms: u32,

    fn init(allocator: Allocator, io: Io, options: Options) !ConnectionPool {
        if (!http.isValidBearerToken(options.token)) return error.InvalidToken;
        _ = try http.Parser.init(options.http_limits);
        if (options.max_connections == 0 or options.max_connections > max_workers or
            options.kernel_backlog == 0 or options.kernel_backlog > 4096 or
            options.request_timeout_ms == 0 or options.request_timeout_ms > 600_000 or
            options.max_requests_per_connection == 0 or options.max_requests_per_connection > 1024 or
            options.idle_timeout_ms == 0 or options.idle_timeout_ms > 600_000 or
            options.connection_lifetime_ms == 0 or options.connection_lifetime_ms > 600_000 or
            options.max_response_bytes < 128 or options.callback_memory_bytes < 1024 or
            options.allowed_origins.len > max_origins or options.credentials.len >= max_credentials or
            options.http_limits.max_target_bytes < 4 or
            options.http_limits.max_header_line_bytes < "Authorization: Bearer ".len + options.token.len)
            return error.InvalidOptions;

        const response_capacity = try add(options.max_response_bytes, 512);
        const per_worker = try add(try add(options.http_limits.max_request_bytes, response_capacity), options.callback_memory_bytes);
        var total = try add(try multiply(per_worker, options.max_connections), options.token.len);
        for (options.credentials) |credential| {
            if (!http.isValidBearerToken(credential.token) or credential.principal_id.len == 0 or credential.principal_id.len > 160)
                return error.InvalidCredential;
            total = try add(total, try add(credential.token.len, credential.principal_id.len));
        }
        for (options.allowed_origins) |origin| {
            if (origin.len == 0 or origin.len > 256 or std.mem.eql(u8, origin, "*")) return error.InvalidOrigin;
            for (origin) |byte| if (byte < 0x21 or byte > 0x7e) return error.InvalidOrigin;
            total = try add(total, origin.len);
        }
        if (total > options.max_buffer_bytes) return error.BufferBudgetExceeded;
        const storage = try allocator.alloc(u8, total);
        errdefer allocator.free(storage);
        var arena = std.heap.FixedBufferAllocator.init(storage);
        const token = try arena.allocator().dupe(u8, options.token);
        var credentials: [max_credentials]Credential = undefined;
        credentials[0] = .{ .token = token, .principal_id = "owner", .can_write = true, .can_control_receipts = options.owner_can_control_receipts };
        for (options.credentials, 0..) |credential, index| credentials[index + 1] = .{
            .token = try arena.allocator().dupe(u8, credential.token),
            .principal_id = try arena.allocator().dupe(u8, credential.principal_id),
            .can_write = credential.can_write,
            .can_control_receipts = credential.can_control_receipts,
        };
        var origins: [max_origins][]const u8 = undefined;
        for (options.allowed_origins, 0..) |origin, index| origins[index] = try arena.allocator().dupe(u8, origin);
        var workers: [max_workers]WorkerBuffers = undefined;
        for (workers[0..options.max_connections]) |*worker| worker.* = .{
            .request = try arena.allocator().alloc(u8, options.http_limits.max_request_bytes),
            .response = try arena.allocator().alloc(u8, response_capacity),
            .callback = try arena.allocator().alloc(u8, options.callback_memory_bytes),
        };

        return .{
            .allocator = allocator,
            .io = io,
            .endpoint_port = options.port,
            .storage = storage,
            .token = token,
            .credentials = credentials,
            .credential_count = options.credentials.len + 1,
            .origins = origins,
            .origin_count = options.allowed_origins.len,
            .workers = workers,
            .limits = options.http_limits,
            .max_response_bytes = options.max_response_bytes,
            .timeout_ms = options.request_timeout_ms,
            .max_requests_per_connection = options.max_requests_per_connection,
            .idle_timeout_ms = options.idle_timeout_ms,
            .connection_lifetime_ms = options.connection_lifetime_ms,
        };
    }

    fn deinit(self: *ConnectionPool) void {
        std.crypto.secureZero(u8, @constCast(self.token));
        self.allocator.free(self.storage);
    }

    fn serveConnection(self: *ConnectionPool, stream: Io.net.Stream, buffers: *WorkerBuffers, handler: Handler, connection_id: u64) !void {
        const total_deadline: Io.Clock.Timestamp = .fromNow(self.io, .{ .raw = .fromMilliseconds(self.connection_lifetime_ms), .clock = .awake });
        var used: usize = 0;
        var completed: usize = 0;
        while (completed < self.max_requests_per_connection) {
            if (Io.Clock.Timestamp.compare(Io.Clock.Timestamp.now(self.io, .awake), .gte, total_deadline)) return;
            if (completed > 0 and used == 0) {
                const idle_deadline = earlier(total_deadline, Io.Clock.Timestamp.fromNow(self.io, .{ .raw = .fromMilliseconds(self.idle_timeout_ms), .clock = .awake }));
                const first = try self.readTimed(stream, buffers.request, idle_deadline);
                if (first == 0) return;
                used = first;
            }
            const request_deadline = earlier(total_deadline, Io.Clock.Timestamp.fromNow(self.io, .{ .raw = .fromMilliseconds(self.timeout_ms), .clock = .awake }));
            const keep = try self.serveFrameTimed(stream, buffers, &used, handler, request_deadline, completed + 1 < self.max_requests_per_connection, total_deadline, connection_id);
            completed += 1;
            if (!keep) return;
        }
    }

    fn readTimed(self: *ConnectionPool, stream: Io.net.Stream, output: []u8, deadline: Io.Clock.Timestamp) !usize {
        const Completion = union(enum) { read: anyerror!usize, timeout: Io.Cancelable!void };
        var results: [2]Completion = undefined;
        var select: Io.Select(Completion) = .init(self.io, &results);
        defer select.cancelDiscard();
        try select.concurrent(.read, readChunk, .{ self.io, stream, output });
        try select.concurrent(.timeout, waitDeadline, .{ self.io, deadline });
        return switch (try select.await()) {
            .read => |result| result,
            .timeout => |result| {
                try result;
                return error.DeadlineExceeded;
            },
        };
    }

    fn serveFrameTimed(self: *ConnectionPool, stream: Io.net.Stream, buffers: *WorkerBuffers, used: *usize, handler: Handler, deadline: Io.Clock.Timestamp, may_reuse: bool, total_deadline: Io.Clock.Timestamp, connection_id: u64) !bool {
        const Completion = union(enum) { frame: anyerror!bool, timeout: Io.Cancelable!void };
        var results: [2]Completion = undefined;
        var select: Io.Select(Completion) = .init(self.io, &results);
        defer select.cancelDiscard();
        try select.concurrent(.frame, serveFrame, .{ self, stream, buffers, used, handler, deadline, may_reuse, total_deadline, connection_id });
        try select.concurrent(.timeout, waitDeadline, .{ self.io, deadline });
        return switch (try select.await()) {
            .frame => |result| result,
            .timeout => |result| {
                try result;
                return error.DeadlineExceeded;
            },
        };
    }

    fn serveFrame(self: *ConnectionPool, stream: Io.net.Stream, buffers: *WorkerBuffers, used: *usize, handler: Handler, deadline: Io.Clock.Timestamp, may_reuse: bool, total_deadline: Io.Clock.Timestamp, connection_id: u64) !bool {
        var parser = try http.Parser.init(self.limits);
        var arena = std.heap.FixedBufferAllocator.init(buffers.callback);
        const context = RequestContext{ .allocator = arena.allocator(), .io = self.io, .body = &.{}, .deadline = deadline, .route = undefined, .principal_id = &.{}, .can_write = false, .connection_id = connection_id };
        const frame: http.Frame = while (true) {
            try context.check();
            if (parser.parseFrame(buffers.request[0..used.*]) catch |err| {
                try self.send(stream, buffers, parseStatus(err), "{\"error\":\"invalid_http_request\"}");
                return false;
            }) |complete| break complete;
            if (used.* == buffers.request.len) {
                try self.send(stream, buffers, .payload_too_large, "{\"error\":\"request_too_large\"}");
                return false;
            }
            const count = try readChunk(self.io, stream, buffers.request[used.*..][0..@min(8192, buffers.request.len - used.*)]);
            if (count == 0) {
                if (used.* > 0) try self.send(stream, buffers, .bad_request, "{\"error\":\"incomplete_request\"}");
                return false;
            }
            used.* += count;
        };
        const request = frame.request;
        if (!self.allowedHost(request.host)) {
            try self.send(stream, buffers, .forbidden, "{\"error\":\"host_not_allowed\"}");
            return false;
        }
        if (!self.allowedOrigin(request.origin)) {
            try self.send(stream, buffers, .forbidden, "{\"error\":\"origin_not_allowed\"}");
            return false;
        }
        const credential = self.resolveCredential(request.authorization) orelse {
            try self.send(stream, buffers, .unauthorized, "{\"error\":\"unauthorized\"}");
            return false;
        };
        const route = Route.parse(request.target) orelse {
            try self.send(stream, buffers, .not_found, "{\"error\":\"route_not_found\"}");
            return false;
        };
        if (!request.isJson()) {
            try self.send(stream, buffers, .unsupported_media_type, "{\"error\":\"json_required\"}");
            return false;
        }
        var authenticated = context;
        authenticated.body = request.body;
        authenticated.route = route;
        authenticated.principal_id = credential.principal_id;
        authenticated.can_write = credential.can_write;
        authenticated.can_control_receipts = credential.can_control_receipts;
        try authenticated.check();
        const response = handler.function(handler.context, authenticated) catch |err| switch (err) {
            error.Canceled, error.DeadlineExceeded => return err,
            error.OutOfMemory => {
                try self.send(stream, buffers, .service_unavailable, "{\"error\":\"request_budget_exhausted\"}");
                return false;
            },
            else => {
                try self.send(stream, buffers, .internal_server_error, "{\"error\":\"operation_failed\"}");
                return false;
            },
        };
        try authenticated.check();
        if (response.body.len > self.max_response_bytes) {
            try self.send(stream, buffers, .service_unavailable, "{\"error\":\"response_budget_exhausted\"}");
            return false;
        }
        const successful = switch (response.status) {
            .ok, .created, .accepted => true,
            else => false,
        };
        const refusal = response.retry_after_seconds != null and switch (response.status) {
            .too_many_requests, .service_unavailable => true,
            else => false,
        };
        const keep = (successful or refusal) and may_reuse and !request.connection_close and
            Io.Clock.Timestamp.compare(Io.Clock.Timestamp.now(self.io, .awake), .lt, total_deadline);
        try self.sendRetry(stream, buffers, response.status, response.body, !keep, if (refusal) response.retry_after_seconds else null);
        const remaining = used.* - frame.consumed;
        std.mem.copyForwards(u8, buffers.request[0..remaining], buffers.request[frame.consumed..used.*]);
        used.* = remaining;
        return keep;
    }

    fn send(self: *ConnectionPool, stream: Io.net.Stream, buffers: *WorkerBuffers, status: http.Status, json: []const u8) !void {
        return self.sendMode(stream, buffers, status, json, true);
    }

    fn sendMode(self: *ConnectionPool, stream: Io.net.Stream, buffers: *WorkerBuffers, status: http.Status, json: []const u8, should_close: bool) !void {
        return self.sendRetry(stream, buffers, status, json, should_close, null);
    }

    fn sendRetry(self: *ConnectionPool, stream: Io.net.Stream, buffers: *WorkerBuffers, status: http.Status, json: []const u8, should_close: bool, retry_after_seconds: ?u32) !void {
        const response = try http.encodeJsonResponseRetry(buffers.response, status, json, should_close, retry_after_seconds);
        var writer = stream.writer(self.io, &.{});
        writer.interface.writeAll(response) catch return writer.err orelse error.WriteFailed;
    }

    fn allowedHost(self: *const ConnectionPool, host: []const u8) bool {
        var buffer: [64]u8 = undefined;
        const numeric = std.fmt.bufPrint(&buffer, "127.0.0.1:{d}", .{self.endpoint_port}) catch unreachable;
        if (std.mem.eql(u8, host, numeric)) return true;
        const named = std.fmt.bufPrint(&buffer, "localhost:{d}", .{self.endpoint_port}) catch unreachable;
        return std.mem.eql(u8, host, named);
    }

    fn allowedOrigin(self: *const ConnectionPool, origin: ?[]const u8) bool {
        const value = origin orelse return true;
        for (self.origins[0..self.origin_count]) |allowed| if (std.mem.eql(u8, value, allowed)) return true;
        return false;
    }

    fn resolveCredential(self: *const ConnectionPool, authorization: ?[]const u8) ?Credential {
        const value = authorization orelse return null;
        const prefix = "Bearer ";
        if (!std.mem.startsWith(u8, value, prefix)) return null;
        const supplied = value[prefix.len..];
        var found: ?Credential = null;
        // Do not return early: every configured credential gets the same
        // constant-time comparison work for a syntactically valid bearer.
        for (self.credentials[0..self.credential_count]) |credential| {
            if (credential.token.len == supplied.len and timingSafeEql(credential.token, supplied)) found = credential;
        }
        return found;
    }
};

fn timingSafeEql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var different: u8 = 0;
    for (a, b) |left, right| different |= left ^ right;
    return different == 0;
}

fn waitDeadline(io: Io, deadline: Io.Clock.Timestamp) Io.Cancelable!void {
    try deadline.wait(io);
}

fn earlier(left: Io.Clock.Timestamp, right: Io.Clock.Timestamp) Io.Clock.Timestamp {
    return if (Io.Clock.Timestamp.compare(left, .lt, right)) left else right;
}

fn readChunk(io: Io, stream: Io.net.Stream, output: []u8) !usize {
    var reader = stream.reader(io, &.{});
    var destination = [_][]u8{output};
    return reader.interface.readVec(&destination) catch |err| switch (err) {
        error.EndOfStream => 0,
        error.ReadFailed => reader.err orelse error.ReadFailed,
    };
}

fn add(a: usize, b: usize) error{InvalidOptions}!usize {
    const value, const overflow = @addWithOverflow(a, b);
    if (overflow != 0) return error.InvalidOptions;
    return value;
}

fn multiply(a: usize, b: usize) error{InvalidOptions}!usize {
    const value, const overflow = @mulWithOverflow(a, b);
    if (overflow != 0) return error.InvalidOptions;
    return value;
}

fn parseStatus(err: http.ParseError) http.Status {
    return switch (err) {
        error.RequestTooLarge, error.BodyTooLarge => .payload_too_large,
        error.HeadersTooLarge, error.HeaderLineTooLong, error.RequestLineTooLong, error.TooManyHeaders => .request_header_fields_too_large,
        error.UnsupportedMethod => .method_not_allowed,
        error.UnsupportedVersion => .http_version_not_supported,
        error.MissingContentLength => .length_required,
        error.UnsupportedContentEncoding => .unsupported_media_type,
        error.UnsupportedExpectation => .expectation_failed,
        error.UnsupportedTransferEncoding => .not_implemented,
        else => .bad_request,
    };
}

const testing = std.testing;

fn testOptions() Options {
    return .{
        .token = "test-secret",
        .max_connections = 2,
        .request_timeout_ms = 1000,
        .http_limits = .{
            .max_request_bytes = 5120,
            .max_header_bytes = 1024,
            .max_request_line_bytes = 256,
            .max_header_line_bytes = 512,
            .max_headers = 16,
            .max_target_bytes = 128,
            .max_body_bytes = 4096,
        },
        .max_response_bytes = 1024,
        .callback_memory_bytes = 8192,
        .max_buffer_bytes = 64 * 1024,
    };
}

fn echo(_: ?*anyopaque, context: RequestContext) !Response {
    try context.check();
    return .{ .body = try context.allocator.dupe(u8, context.body) };
}

fn testWire(allocator: Allocator, port: u16, fields: []const u8, body: []const u8) ![]u8 {
    return testWirePath(allocator, port, "/v1/status", fields, body);
}

fn testWirePath(allocator: Allocator, port: u16, path: []const u8, fields: []const u8, body: []const u8) ![]u8 {
    return std.fmt.allocPrint(allocator, "POST {s} HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nContent-Length: {d}\r\n{s}\r\n{s}", .{ path, port, body.len, fields, body });
}

fn exchange(io: Io, port: u16, wire: []const u8, output: []u8) !usize {
    const address: Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = port } };
    // Zig 0.16's threaded POSIX backend does not implement connect timeouts.
    // exchangeBounded provides the test deadline and cancels this operation.
    const stream = try address.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var writer = stream.writer(io, &.{});
    writer.interface.writeAll(wire) catch return writer.err orelse error.WriteFailed;
    var reader = stream.reader(io, &.{});
    var used: usize = 0;
    while (used < output.len) {
        var destination = [_][]u8{output[used..]};
        used += reader.interface.readVec(&destination) catch |err| switch (err) {
            error.EndOfStream => return used,
            error.ReadFailed => return reader.err orelse error.ReadFailed,
        };
    }
    return error.TestOutputTooSmall;
}

fn exchangeBounded(io: Io, port: u16, wire: []const u8, output: []u8) !usize {
    const Completion = union(enum) { result: anyerror!usize, timeout: Io.Cancelable!void };
    var results: [2]Completion = undefined;
    var select: Io.Select(Completion) = .init(io, &results);
    defer select.cancelDiscard();
    try select.concurrent(.result, exchange, .{ io, port, wire, output });
    const deadline: Io.Clock.Timestamp = .fromNow(io, .{ .raw = .fromSeconds(5), .clock = .awake });
    try select.concurrent(.timeout, waitDeadline, .{ io, deadline });
    return switch (try select.await()) {
        .result => |result| result,
        .timeout => error.TestDeadlineExceeded,
    };
}

test "startup rejects invalid credentials options and overflow before listening" {
    var options = testOptions();
    options.token = "";
    try testing.expectError(error.InvalidToken, Server.start(testing.failing_allocator, testing.io, options));
    options = testOptions();
    options.max_connections = 0;
    try testing.expectError(error.InvalidOptions, Server.start(testing.failing_allocator, testing.io, options));
    options = testOptions();
    options.kernel_backlog = 0;
    try testing.expectError(error.InvalidOptions, Server.start(testing.failing_allocator, testing.io, options));
    options = testOptions();
    options.max_response_bytes = std.math.maxInt(usize);
    try testing.expectError(error.InvalidOptions, Server.start(testing.failing_allocator, testing.io, options));
    options = testOptions();
    options.max_buffer_bytes = 1;
    try testing.expectError(error.BufferBudgetExceeded, Server.start(testing.failing_allocator, testing.io, options));
    options = testOptions();
    options.allowed_origins = &.{"*"};
    try testing.expectError(error.InvalidOrigin, Server.start(testing.failing_allocator, testing.io, options));
    try testing.expectError(error.OutOfMemory, Server.start(testing.failing_allocator, testing.io, testOptions()));
}

test "ephemeral listener owns configuration and enforces auth host origin JSON and route" {
    var runtime: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(32) });
    defer runtime.deinit();
    const io = runtime.io();
    var token = "test-secret".*;
    var origin = "http://localhost:3000".*;
    var options = testOptions();
    options.token = &token;
    options.allowed_origins = &.{&origin};
    var server = try Server.start(testing.allocator, io, options);
    defer server.close();
    @memset(&token, 'x');
    @memset(&origin, 'x');
    try testing.expect(server.port() != 0);
    try testing.expectEqualSlices(u8, &.{ 127, 0, 0, 1 }, &server.listener.socket.address.ip4.bytes);
    var running = try io.concurrent(Server.run, .{ &server, Handler{ .function = echo } });
    defer running.cancel(io) catch {};
    const cases = .{
        .{ "Authorization: Bearer test-secret\r\nContent-Type: application/json\r\n", "200 OK" },
        .{ "Authorization: Bearer wrong\r\nContent-Type: application/json\r\n", "401 Unauthorized" },
        .{ "Content-Type: application/json\r\n", "401 Unauthorized" },
        .{ "Authorization: Bearer test-secret\r\nContent-Type: text/plain\r\n", "415 Unsupported Media Type" },
        .{ "Authorization: Bearer test-secret\r\nContent-Type: application/json\r\nOrigin: http://evil.test\r\n", "403 Forbidden" },
        .{ "Authorization: Bearer test-secret\r\nContent-Type: application/json\r\nOrigin: http://localhost:3000\r\n", "200 OK" },
    };
    inline for (cases) |case| {
        const wire = try testWire(testing.allocator, server.port(), case[0], "{\"ok\":true}");
        defer testing.allocator.free(wire);
        var output: [2048]u8 = undefined;
        const used = try exchangeBounded(io, server.port(), wire, &output);
        try testing.expect(std.mem.startsWith(u8, output[0..used], "HTTP/1.1 " ++ case[1]));
        try testing.expect(std.mem.indexOf(u8, output[0..used], "Access-Control-Allow-Origin") == null);
    }
    const invalid_host = "POST /v1/status HTTP/1.1\r\nHost: attacker.test\r\nAuthorization: Bearer test-secret\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
    var output: [2048]u8 = undefined;
    const used = try exchangeBounded(io, server.port(), invalid_host, &output);
    try testing.expect(std.mem.startsWith(u8, output[0..used], "HTTP/1.1 403"));
    try testing.expect(!server.connections.allowedHost("127.0.0.1"));
    try testing.expect(!server.connections.allowedHost("localhost:1"));
    const invalid_path = try std.fmt.allocPrint(testing.allocator, "POST /other HTTP/1.1\r\nHost: localhost:{d}\r\nAuthorization: Bearer test-secret\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}", .{server.port()});
    defer testing.allocator.free(invalid_path);
    const path_used = try exchangeBounded(io, server.port(), invalid_path, &output);
    try testing.expect(std.mem.startsWith(u8, output[0..path_used], "HTTP/1.1 404"));
    try testing.expectError(error.Canceled, running.cancel(io));
    try testing.expectEqual(@as(usize, 0), server.active_connections.load(.acquire));
}

test "every prototype route is framed over a socket and scoped credentials resolve" {
    var runtime: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(32) });
    defer runtime.deinit();
    const io = runtime.io();
    var options = testOptions();
    options.credentials = &.{.{ .token = "reader-secret", .principal_id = "fixture-reader", .can_write = false }};
    var server = try Server.start(testing.allocator, io, options);
    defer server.close();
    var running = try io.concurrent(Server.run, .{ &server, Handler{ .function = scopedEcho } });
    defer running.cancel(io) catch {};
    const routes = [_][]const u8{ "/v1/command", "/v1/query", "/v1/events/batch", "/v1/status", "/v1/changes" };
    for (routes) |route| {
        const wire = try testWirePath(testing.allocator, server.port(), route, "Authorization: Bearer reader-secret\r\nContent-Type: application/json\r\n", "{}");
        defer testing.allocator.free(wire);
        var output: [2048]u8 = undefined;
        const used = try exchangeBounded(io, server.port(), wire, &output);
        const expected = switch (Route.parse(route).?) {
            .command, .events_batch => "HTTP/1.1 403",
            else => "HTTP/1.1 200",
        };
        try testing.expect(std.mem.startsWith(u8, output[0..used], expected));
    }
}

fn scopedEcho(_: ?*anyopaque, context: RequestContext) !Response {
    if (!context.can_write and switch (context.route) {
        .command, .events_batch => true,
        else => false,
    })
        return .{ .status = .forbidden, .body = "{\"error\":\"forbidden\"}" };
    return echo(null, context);
}

const Gate = struct {
    arrived: std.atomic.Value(usize) = .init(0),
    event: Io.Event = .unset,

    fn handle(raw: ?*anyopaque, context: RequestContext) !Response {
        const gate: *Gate = @ptrCast(@alignCast(raw.?));
        if (gate.arrived.fetchAdd(1, .acq_rel) + 1 == 2) gate.event.set(context.io);
        try gate.event.wait(context.io);
        return echo(null, context);
    }
};

test "two independent callbacks overlap within fixed workers" {
    var runtime: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(32) });
    defer runtime.deinit();
    const io = runtime.io();
    var server = try Server.start(testing.allocator, io, testOptions());
    defer server.close();
    var gate: Gate = .{};
    var running = try io.concurrent(Server.run, .{ &server, Handler{ .context = &gate, .function = Gate.handle } });
    defer running.cancel(io) catch {};
    const wire = try testWire(testing.allocator, server.port(), "Authorization: Bearer test-secret\r\nContent-Type: application/json\r\n", "{}");
    defer testing.allocator.free(wire);
    var first_output: [2048]u8 = undefined;
    var second_output: [2048]u8 = undefined;
    var first = try io.concurrent(exchangeBounded, .{ io, server.port(), wire, &first_output });
    defer _ = first.cancel(io) catch {};
    var second = try io.concurrent(exchangeBounded, .{ io, server.port(), wire, &second_output });
    defer _ = second.cancel(io) catch {};
    const first_len = try first.await(io);
    const second_len = try second.await(io);
    try testing.expect(std.mem.startsWith(u8, first_output[0..first_len], "HTTP/1.1 200"));
    try testing.expect(std.mem.startsWith(u8, second_output[0..second_len], "HTTP/1.1 200"));
    try testing.expectEqual(@as(usize, 2), gate.arrived.load(.acquire));
}

test "stalled partial requests expire and free the only worker" {
    var runtime: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    var options = testOptions();
    options.max_connections = 1;
    options.request_timeout_ms = 50;
    var server = try Server.start(testing.allocator, io, options);
    defer server.close();
    var running = try io.concurrent(Server.run, .{ &server, Handler{ .function = echo } });
    defer running.cancel(io) catch {};
    const address: Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = server.port() } };
    const stalled = try address.connect(io, .{ .mode = .stream });
    defer stalled.close(io);
    var writer = stalled.writer(io, &.{});
    try writer.interface.writeAll("POST /v1/status HTTP/1.1\r\n");
    const wire = try testWire(testing.allocator, server.port(), "Authorization: Bearer test-secret\r\nContent-Type: application/json\r\n", "{}");
    defer testing.allocator.free(wire);
    var output: [2048]u8 = undefined;
    const used = try exchangeBounded(io, server.port(), wire, &output);
    try testing.expect(std.mem.startsWith(u8, output[0..used], "HTTP/1.1 200"));
    try testing.expectError(error.Canceled, running.cancel(io));
    try testing.expectEqual(@as(usize, 0), server.active_connections.load(.acquire));
}

fn exhaust(_: ?*anyopaque, context: RequestContext) !Response {
    _ = try context.allocator.alloc(u8, 1024 * 1024);
    return .{ .body = "{}" };
}

test "callback allocation cannot exceed its request arena" {
    var runtime: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    var server = try Server.start(testing.allocator, io, testOptions());
    defer server.close();
    var running = try io.concurrent(Server.run, .{ &server, Handler{ .function = exhaust } });
    defer running.cancel(io) catch {};
    const wire = try testWire(testing.allocator, server.port(), "Authorization: Bearer test-secret\r\nContent-Type: application/json\r\n", "{}");
    defer testing.allocator.free(wire);
    var output: [2048]u8 = undefined;
    const used = try exchangeBounded(io, server.port(), wire, &output);
    try testing.expect(std.mem.startsWith(u8, output[0..used], "HTTP/1.1 503"));
    try testing.expect(std.mem.indexOf(u8, output[0..used], "request_budget_exhausted") != null);
}

fn refuse(_: ?*anyopaque, context: RequestContext) !Response {
    try context.check();
    if (std.mem.eql(u8, context.body, "{\"n\":1}")) return .{ .status = .service_unavailable, .body = "{\"busy\":true}", .retry_after_seconds = 1 };
    return .{ .status = .service_unavailable, .body = "{\"plain\":true}" };
}

test "explicit 503 refusal keeps a keep-alive connection and plain 503 closes it" {
    var runtime: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    var options = testOptions();
    options.max_connections = 1;
    var server = try Server.start(testing.allocator, io, options);
    defer server.close();
    var running = try io.concurrent(Server.run, .{ &server, Handler{ .function = refuse } });
    defer running.cancel(io) catch {};
    const fields = "Authorization: Bearer test-secret\r\nContent-Type: application/json\r\n";
    const first = try testWire(testing.allocator, server.port(), fields, "{\"n\":1}");
    defer testing.allocator.free(first);
    const second = try testWire(testing.allocator, server.port(), fields, "{\"n\":2}");
    defer testing.allocator.free(second);
    const pipelined = try std.mem.concat(testing.allocator, u8, &.{ first, second });
    defer testing.allocator.free(pipelined);
    var output: [4096]u8 = undefined;
    const used = try exchangeBounded(io, server.port(), pipelined, &output);
    const reply = output[0..used];
    const split = std.mem.indexOf(u8, reply, "{\"busy\":true}").? + "{\"busy\":true}".len;
    try testing.expect(std.mem.startsWith(u8, reply, "HTTP/1.1 503"));
    try testing.expect(std.mem.indexOf(u8, reply[0..split], "Connection: keep-alive\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, reply[0..split], "Retry-After: 1\r\n") != null);
    try testing.expect(std.mem.startsWith(u8, reply[split..], "HTTP/1.1 503"));
    try testing.expect(std.mem.indexOf(u8, reply[split..], "Connection: close\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, reply[split..], "Retry-After") == null);
}
