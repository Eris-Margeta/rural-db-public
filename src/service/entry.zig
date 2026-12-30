//! Process-owned service lifecycle and bounded local command client.
const std = @import("std");
const Database = @import("../engine/database.zig").Database;
const profile = @import("profile.zig");
const transport = @import("../transport/loopback.zig");
const application_module = @import("application.zig");
const Application = application_module.Application;
const connection = @import("../client/connection.zig");
const Session = @import("../client/session.zig").Session;
const wire = @import("../product/wire.zig");
const recovery_module = @import("recovery.zig");
const runtime = @import("runtime.zig");

/// A closed stdout pipe means the consumer has finished reading.
pub fn stdoutResult(result: std.Io.File.Writer.Error!void) std.Io.File.Writer.Error!void {
    result catch |err| switch (err) {
        error.BrokenPipe => std.process.exit(0),
        else => return err,
    };
}

var stopping: std.atomic.Value(bool) = .init(false);
fn stop(_: std.posix.SIG) callconv(.c) void {
    stopping.store(true, .release);
}
const Running = struct {
    server: *transport.Server,
    application: *Application,
    done: std.atomic.Value(bool) = .init(false),
    failure: ?anyerror = null,
    fn run(self: *Running) void {
        self.server.run(.{ .context = self.application, .function = Application.dispatch }) catch |err| {
            self.failure = err;
        };
        self.done.store(true, .release);
    }
};

/// Short verbs consume a protocol-2 request envelope from a JSON file. The
/// verb supplies only the operation; identity, epoch and preconditions stay
/// caller-owned so retries cannot silently become new intents.
pub const ShortVerb = enum {
    create,
    get,
    query,
    patch,
    delete,
    batch,
    fork,

    pub fn route(self: ShortVerb) connection.Route {
        return switch (self) {
            .get, .query => .query,
            else => .command,
        };
    }

    pub fn refusalReason(self: ShortVerb) ?[]const u8 {
        return switch (self) {
            .patch => "patch: the service refuses the removed patch operation; use request command with merge_patch\n",
            else => null,
        };
    }
};

pub fn prepareShortRequest(a: std.mem.Allocator, verb: ShortVerb, raw: []const u8) ![]u8 {
    if (verb.refusalReason() != null) return error.FeatureUnavailable;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const scratch = arena.allocator();
    try @import("../mcp/framing.zig").preflight(scratch, raw, .{ .max_message_bytes = 1024 * 1024, .max_depth = 16, .max_fields = 4096, .max_values = 8192, .max_value_bytes = 64 * 1024 });
    var value = try std.json.parseFromSliceLeaky(std.json.Value, scratch, raw, .{ .duplicate_field_behavior = .@"error", .allocate = .alloc_always, .parse_numbers = false });
    if (value != .object) return error.InvalidRequest;
    const protocol_value = value.object.get("protocol") orelse return error.InvalidRequest;
    if (protocol_value != .string) return error.InvalidRequest;
    try wire.protocolMatches(protocol_value.string);
    if (value.object.get("operation")) |operation| {
        if (operation != .string or !std.mem.eql(u8, operation.string, @tagName(verb))) return error.InvalidOperation;
    } else try value.object.put(scratch, "operation", .{ .string = @tagName(verb) });
    return std.json.Stringify.valueAlloc(a, value, .{});
}

pub fn prepareBackupRequest(a: std.mem.Allocator, identity: []const u8, epoch: u64) ![]u8 {
    _ = try wire.parseRequestId(identity);
    if (epoch == 0) return error.InvalidReceiptEpoch;
    var epoch_buffer: [20]u8 = undefined;
    return std.json.Stringify.valueAlloc(a, .{
        .protocol = @import("../product/contracts.zig").protocol,
        .receipt_epoch = try std.fmt.bufPrint(&epoch_buffer, "{d}", .{epoch}),
        .request_id = identity,
        .branch_id = "1",
        .operation = "backup",
        .arguments = struct {}{},
    }, .{});
}

pub fn execute(init: std.process.Init, args: []const []const u8) !bool {
    if (args.len < 2) return false;
    if (std.meta.stringToEnum(ShortVerb, args[1])) |verb| {
        if (verb.refusalReason()) |reason| {
            try std.Io.File.stderr().writeStreamingAll(init.io, reason);
            return error.FeatureUnavailable;
        }
        if (args.len != 4) {
            try std.Io.File.stderr().writeStreamingAll(init.io, "Usage: rural <create|get|query|delete|batch|fork> <profile-dir> <protocol-2-json-file>\n");
            return error.InvalidArguments;
        }
        const a = init.arena.allocator();
        const raw = try std.Io.Dir.cwd().readFileAlloc(init.io, args[3], a, .limited(1024 * 1024 + 1));
        const prepared = try prepareShortRequest(a, verb, raw);
        try exchange(init, args[2], verb.route(), prepared);
    } else if (std.mem.eql(u8, args[1], "produce")) {
        if (args.len != 5) return error.InvalidArguments;
        try @import("../client/producer.zig").execute(init, args);
    } else if (std.mem.eql(u8, args[1], "mcp")) {
        if (args.len != 4) return error.InvalidArguments;
        try @import("../mcp/local.zig").run(init, args[2], args[3]);
    } else if (std.mem.eql(u8, args[1], "serve")) {
        try serve(init, args);
    } else if (std.mem.eql(u8, args[1], "request-as")) {
        if (args.len != 6) return error.InvalidArguments;
        const principal: @import("../client/session.zig").Principal = if (std.mem.eql(u8, args[3], "fixture-a")) .fixture_a else if (std.mem.eql(u8, args[3], "fixture-b")) .fixture_b else return error.InvalidPrincipal;
        const route = std.meta.stringToEnum(connection.Route, args[4]) orelse return error.InvalidRoute;
        if (route != .command and route != .query) return error.InvalidRoute;
        const raw = try std.Io.Dir.cwd().readFileAlloc(init.io, args[5], init.arena.allocator(), .limited(1024 * 1024 + 1));
        try exchangePrincipal(init, args[2], route, raw, principal);
    } else if (std.mem.eql(u8, args[1], "request")) {
        if (args.len != 5) return error.InvalidArguments;
        const route = std.meta.stringToEnum(connection.Route, args[3]) orelse return error.InvalidRoute;
        if (route != .command and route != .query and route != .status) return error.InvalidRoute;
        try request(init, args[2], route, args[4]);
    } else if (std.mem.eql(u8, args[1], "status")) {
        if (args.len != 3) return error.InvalidArguments;
        try request(init, args[2], .status, null);
    } else if (std.mem.eql(u8, args[1], "backup")) {
        if (args.len != 4) return error.InvalidArguments;
        _ = try wire.parseRequestId(args[3]);
        const session = try Session.load(init.arena.allocator(), init.io, args[2]);
        const epoch = try session.currentReceiptEpoch(init.gpa, init.io);
        const raw = try prepareBackupRequest(init.arena.allocator(), args[3], epoch);
        try exchangeSession(init, &session, .command, raw);
    } else if (std.mem.eql(u8, args[1], "checkpoint")) {
        if (args.len != 4) return error.InvalidArguments;
        try publishCheckpoint(init, args[2], args[3]);
    } else if (std.mem.eql(u8, args[1], "restore")) {
        if (args.len != 5) return error.InvalidArguments;
        try restore(init, args);
    } else if (std.mem.eql(u8, args[1], "compact")) {
        if (args.len != 6) return error.InvalidArguments;
        try compactStore(init, args);
    } else return false;
    return true;
}

fn publishCheckpoint(init: std.process.Init, parent_name: []const u8, store_name: []const u8) !void {
    const parent = try std.Io.Dir.cwd().openDir(init.io, parent_name, .{});
    defer parent.close(init.io);
    var db = try Database.open(init.gpa, init.io, parent, store_name, serve_database_options);
    defer db.close();
    var nonce: [16]u8 = undefined;
    try init.io.randomSecure(&nonce);
    // Alphanumeric nonce for temporary publication names.
    const digits = "0123456789abcdefghijklmnopqrstuvwxyz";
    var printable: [16]u8 = undefined;
    for (&printable, nonce) |*out, byte| out.* = digits[byte % digits.len];
    const manifest = try db.publishCheckpoint(&printable);
    const line = try std.fmt.allocPrint(init.arena.allocator(), "checkpoint generation={d} sequence={d}\n", .{ manifest.identity.generation, manifest.identity.sequence });
    try stdoutResult(std.Io.File.stdout().writeStreamingAll(init.io, line));
}

/// `rural serve` rotates receipt epochs itself; see
/// `Application.rotateReceiptsIfDue` for the bounded-retention policy.
pub const serve_receipt_rotation: application_module.ReceiptRotation = .auto;

/// `rural serve` rolls journal segments at 16 MiB (matching ADR-004 D1's
/// `min_journal_bytes`) so periodic checkpoints retire covered segments and
/// writes continue past the 64 MiB single-segment `max_log_bytes` cap.
pub const serve_database_options: @import("../engine/database.zig").Options = .{
    .state = .{ .max_mutations = 128 },
    .journal = .{
        .max_payload = 2 * 1024 * 1024,
        .max_log_bytes = 64 * 1024 * 1024,
        .segment_bytes = 16 * 1024 * 1024,
    },
};

pub const ServeArgs = struct {
    parent: []const u8,
    store: []const u8,
    port: u16 = 0,
    bind_host: []const u8 = "127.0.0.1",
};

fn parseServePort(raw: []const u8) !u16 {
    if (std.mem.lastIndexOfScalar(u8, raw, ':')) |colon| {
        const host = raw[0..colon];
        if (!runtime.isLoopbackHost(host)) return error.NonLoopbackRefused;
        return std.math.cast(u16, wire.parseDecimal(raw[colon + 1 ..]) catch return error.InvalidPort) orelse return error.InvalidPort;
    }
    return std.math.cast(u16, wire.parseDecimal(raw) catch return error.InvalidPort) orelse return error.InvalidPort;
}

fn parseServeBind(raw: []const u8, port_out: *?u16) ![]const u8 {
    if (std.mem.startsWith(u8, raw, "[")) return error.NonLoopbackRefused;
    if (std.mem.lastIndexOfScalar(u8, raw, ':')) |colon| {
        const host = raw[0..colon];
        if (!runtime.isLoopbackHost(host)) return error.NonLoopbackRefused;
        const parsed_port = std.math.cast(u16, wire.parseDecimal(raw[colon + 1 ..]) catch return error.InvalidPort) orelse return error.InvalidPort;
        if (port_out.*) |existing| {
            if (existing != parsed_port) return error.InvalidArguments;
        } else port_out.* = parsed_port;
        return host;
    }
    if (!runtime.isLoopbackHost(raw)) return error.NonLoopbackRefused;
    return raw;
}

/// Parses `rural serve <parent> <store> [port | --port <n>] [--bind <loopback>]`.
/// Refuses non-loopback addresses and malformed or conflicting ports.
pub fn parseServeArgs(args: []const []const u8) !ServeArgs {
    if (args.len < 4 or !std.mem.eql(u8, args[1], "serve")) return error.InvalidArguments;
    var parent: ?[]const u8 = null;
    var store: ?[]const u8 = null;
    var port: ?u16 = null;
    var bind_host: []const u8 = "127.0.0.1";
    var index: usize = 2;
    while (index < args.len) : (index += 1) {
        const arg = args[index];
        if (std.mem.eql(u8, arg, "--port")) {
            index += 1;
            if (index >= args.len or port != null) return error.InvalidArguments;
            port = try parseServePort(args[index]);
        } else if (std.mem.startsWith(u8, arg, "--port=")) {
            if (port != null) return error.InvalidArguments;
            port = try parseServePort(arg["--port=".len..]);
        } else if (std.mem.eql(u8, arg, "--bind") or std.mem.eql(u8, arg, "--host") or std.mem.eql(u8, arg, "--listen")) {
            index += 1;
            if (index >= args.len) return error.InvalidArguments;
            bind_host = try parseServeBind(args[index], &port);
        } else if (std.mem.startsWith(u8, arg, "--bind=") or std.mem.startsWith(u8, arg, "--host=") or std.mem.startsWith(u8, arg, "--listen=")) {
            const eq = std.mem.indexOfScalar(u8, arg, '=').?;
            bind_host = try parseServeBind(arg[eq + 1 ..], &port);
        } else if (std.mem.startsWith(u8, arg, "-")) {
            return error.InvalidArguments;
        } else if (parent == null) {
            parent = arg;
        } else if (store == null) {
            store = arg;
        } else if (port == null) {
            port = try parseServePort(arg);
        } else {
            return error.InvalidArguments;
        }
    }
    return .{
        .parent = parent orelse return error.InvalidArguments,
        .store = store orelse return error.InvalidArguments,
        .port = port orelse 0,
        .bind_host = bind_host,
    };
}

fn serve(init: std.process.Init, args: []const []const u8) !void {
    const parsed = try parseServeArgs(args);
    const parent = try std.Io.Dir.cwd().openDir(init.io, parsed.parent, .{});
    defer parent.close(init.io);
    var db = try Database.open(init.gpa, init.io, parent, parsed.store, serve_database_options);
    defer db.close();
    try profile.bootstrap(&db);
    const credentials = try profile.Credentials.generate(init.io);
    const token = std.fmt.bytesToHex(credentials.token, .lower);
    const intent_enabled = blk: {
        var arena = std.heap.ArenaAllocator.init(init.gpa);
        defer arena.deinit();
        var control = try db.snapshot(2, (try db.status()).context);
        defer control.deinit();
        const catalog = try @import("control_catalog.zig").load(arena.allocator(), &control, null);
        break :blk catalog.intent_enabled;
    };
    var fixture_tokens: [2][32]u8 = undefined;
    var fixture_hex: [2][64]u8 = undefined;
    var additional: [2]transport.Credential = undefined;
    if (intent_enabled) {
        for (&fixture_tokens, &fixture_hex, &additional, [_][]const u8{ "fixture-a", "fixture-b" }) |*secret, *encoded, *credential, principal| {
            try init.io.randomSecure(secret);
            encoded.* = std.fmt.bytesToHex(secret.*, .lower);
            credential.* = .{ .token = encoded, .principal_id = principal, .can_write = true };
        }
    }
    var listener_options = application_module.serveListener(&token, parsed.port, if (intent_enabled) &additional else &.{});
    listener_options.bind_host = parsed.bind_host;
    var server = try transport.Server.start(init.gpa, init.io, listener_options);
    defer server.close();
    const store_dir = try parent.openDir(init.io, parsed.store, .{});
    defer store_dir.close(init.io);
    var recovery = try recovery_module.Recovery.init(init.gpa, init.io, store_dir);
    defer recovery.deinit();
    if (intent_enabled) try profile.publishFixtureTokens(init.gpa, init.io, store_dir, credentials.session_id, fixture_tokens);
    try profile.publishCredentials(init.io, store_dir, credentials);
    var application: Application = .{ .database = &db, .session_id = credentials.session_id, .recovery = &recovery, .listener = &server, .receipt_rotation = serve_receipt_rotation };
    application.adoptCheckpointBaseline();
    application.commit_queue.setLimits(init.io, application_module.serve_admission);
    // The server future declared below cancels/joins before this defer runs.
    defer {
        application.commit_queue.close(init.io);
        application.commit_queue.assertDrained(init.io);
        application.finishPeriodicCheckpoints();
        application.deinitLeases();
    }
    stopping.store(false, .release);
    const action: std.posix.Sigaction = .{ .handler = .{ .handler = stop }, .mask = std.posix.sigemptyset(), .flags = 0 };
    var old_int: std.posix.Sigaction = undefined;
    var old_term: std.posix.Sigaction = undefined;
    std.posix.sigaction(.INT, &action, &old_int);
    defer std.posix.sigaction(.INT, &old_int, null);
    std.posix.sigaction(.TERM, &action, &old_term);
    defer std.posix.sigaction(.TERM, &old_term, null);
    var running: Running = .{ .server = &server, .application = &application };
    var future = try init.io.concurrent(Running.run, .{&running});
    var joined = false;
    defer if (!joined) future.cancel(init.io);
    while (!server.running.load(.acquire) and !running.done.load(.acquire)) {
        try std.Io.sleep(init.io, .fromMilliseconds(1), .awake);
    }
    if (running.done.load(.acquire)) {
        future.cancel(init.io);
        joined = true;
        if (running.failure) |err| if (err != error.Canceled) return err;
        return error.ServerExitedBeforeReady;
    }
    try profile.publishDescriptor(init.gpa, init.io, store_dir, server.port(), (try db.status()).store_id, credentials.session_id, true);
    if (init.environ_map.get("NOTIFY_SOCKET")) |notify_socket| {
        if (notify_socket.len > 0) runtime.notifyState(notify_socket, "READY=1") catch {};
    }
    const endpoint = try std.fmt.allocPrint(init.gpa, "http://127.0.0.1:{d}\n", .{server.port()});
    defer init.gpa.free(endpoint);
    try stdoutResult(std.Io.File.stdout().writeStreamingAll(init.io, endpoint));
    while (!stopping.load(.acquire) and !running.done.load(.acquire)) try std.Io.sleep(init.io, .fromMilliseconds(25), .awake);
    future.cancel(init.io);
    joined = true;
    if (running.failure) |err| if (err != error.Canceled) return err;
}

fn request(init: std.process.Init, directory: []const u8, route: connection.Route, filename: ?[]const u8) !void {
    const a = init.arena.allocator();
    const raw = if (filename) |name| try std.Io.Dir.cwd().readFileAlloc(init.io, name, a, .limited(1024 * 1024 + 1)) else "{}";
    try exchange(init, directory, route, raw);
}

fn exchange(init: std.process.Init, directory: []const u8, route: connection.Route, raw: []const u8) !void {
    return exchangePrincipal(init, directory, route, raw, .owner);
}

fn exchangePrincipal(init: std.process.Init, directory: []const u8, route: connection.Route, raw: []const u8, principal: @import("../client/session.zig").Principal) !void {
    const a = init.arena.allocator();
    const session = try Session.loadPrincipal(a, init.io, directory, principal);
    try exchangeSession(init, &session, route, raw);
}

fn exchangeSession(init: std.process.Init, session: *const Session, route: connection.Route, raw: []const u8) !void {
    const a = init.arena.allocator();
    var response = try session.send(init.gpa, init.io, route, raw, 10_000);
    defer response.deinit();
    const bytes = try std.json.Stringify.valueAlloc(a, response.parsed.value, .{});
    try stdoutResult(std.Io.File.stdout().writeStreamingAll(init.io, bytes));
    try stdoutResult(std.Io.File.stdout().writeStreamingAll(init.io, "\n"));
    if (!response.ok) return error.ServiceRejected;
}

fn restore(init: std.process.Init, args: []const []const u8) !void {
    const source = try std.Io.Dir.cwd().openDir(init.io, std.fs.path.dirname(args[2]) orelse ".", .{});
    defer source.close(init.io);
    const destination = try std.Io.Dir.cwd().openDir(init.io, args[3], .{});
    defer destination.close(init.io);
    var restored = try recovery_module.restore.intoNewDirectoryFrom(init.gpa, init.io, source, std.fs.path.basename(args[2]), destination, args[4], .{
        .state = .{ .max_mutations = 128 },
        .journal = .{ .max_payload = 2 * 1024 * 1024, .max_log_bytes = 64 * 1024 * 1024 },
    }, recovery_module.max_backup_bytes);
    const manifest = restored.manifest;
    restored.database.close();
    const a = init.arena.allocator();
    const bytes = try std.json.Stringify.valueAlloc(a, .{
        .ok = true,
        .manifest = .{
            .store_id = std.fmt.bytesToHex(manifest.store_id, .lower)[0..],
            .last_sequence = try std.fmt.allocPrint(a, "{d}", .{manifest.last_sequence}),
            .journal_bytes = try std.fmt.allocPrint(a, "{d}", .{manifest.journal_bytes}),
            .checksum = std.fmt.bytesToHex(manifest.checksum, .lower)[0..],
        },
        .destination = args[4],
    }, .{});
    try stdoutResult(std.Io.File.stdout().writeStreamingAll(init.io, bytes));
    try stdoutResult(std.Io.File.stdout().writeStreamingAll(init.io, "\n"));
}

fn compactStore(init: std.process.Init, args: []const []const u8) !void {
    const source_parent = try std.Io.Dir.cwd().openDir(init.io, args[2], .{});
    defer source_parent.close(init.io);
    const target_parent = try std.Io.Dir.cwd().openDir(init.io, args[4], .{});
    defer target_parent.close(init.io);
    const result = try recovery_module.compact.intoNewDirectory(
        init.gpa,
        init.io,
        source_parent,
        args[3],
        target_parent,
        args[5],
        .{ .max_payload = 2 * 1024 * 1024, .max_log_bytes = 64 * 1024 * 1024 },
    );
    const line = try std.fmt.allocPrint(
        init.arena.allocator(),
        "compact source_bytes={d} compacted_bytes={d} base_sequence={d} base_offset={d}\n",
        .{ result.source_journal_bytes, result.compacted_journal_bytes, result.base_sequence, result.base_offset },
    );
    try stdoutResult(std.Io.File.stdout().writeStreamingAll(init.io, line));
}
