//! Test-only child: real Application + loopback listener; hang after a successful
//! dispatch builds its response and before the handler returns to listener send.
//! Parent observes the held response on an inherited pipe (not an HTTP ack),
//! SIGKILLs this process, and reopens with shipping `rural`. Not packaged.
//! Not a power-loss or partial-socket-write oracle.
const std = @import("std");
const rural = @import("rural");

const Database = rural.database.Database;
const Application = rural.service_application.Application;
const profile = rural.service_profile;
const transport = rural.service_loopback;
const recovery_module = rural.service_recovery;
const application_module = rural.service_application;
const Io = std.Io;

const Arm = struct {
    event_fd: std.posix.fd_t,
    run_id: []const u8,
    target_request_id: []const u8,
    underlying: Io,
    armed: bool = false,
    fired: bool = false,
};

var arm_state: Arm = undefined;
var stopping: std.atomic.Value(bool) = .init(false);

fn stop(_: std.posix.SIG) callconv(.c) void {
    stopping.store(true, .release);
}

fn hangForever() noreturn {
    while (true) {
        std.Io.sleep(arm_state.underlying, .fromSeconds(1), .awake) catch {};
    }
}

fn reportHeldAndHang(body: []const u8) noreturn {
    // Bounded observation: barrier envelope + held Application JSON body.
    // Explicitly not an HTTP acknowledgment.
    var header: [256]u8 = undefined;
    const prefix = std.fmt.bufPrint(&header, "{{\"run\":\"{s}\",\"child\":{d},\"phase\":\"pre_reply\",\"http_ack\":false,\"held_bytes\":{d}}}\n", .{
        arm_state.run_id,
        std.c.getpid(),
        body.len,
    }) catch hangForever();
    _ = std.c.write(arm_state.event_fd, prefix.ptr, prefix.len);
    _ = std.c.write(arm_state.event_fd, body.ptr, body.len);
    _ = std.c.write(arm_state.event_fd, "\n", 1);
    hangForever();
}

fn requestIdOf(allocator: std.mem.Allocator, body: []const u8) !?[]const u8 {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, body, .{});
    defer parsed.deinit();
    const id = parsed.value.object.get("request_id") orelse return null;
    if (id != .string) return null;
    return try allocator.dupe(u8, id.string);
}

fn responseOkWithReceipt(allocator: std.mem.Allocator, body: []const u8) !bool {
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, body, .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    const ok = obj.get("ok") orelse return false;
    if (ok != .bool or !ok.bool) return false;
    const receipt = obj.get("receipt") orelse return false;
    if (receipt != .object) return false;
    inline for (.{
        "committed_head",
        "branch_id",
        "request_id",
        "store_id",
        "logical_request_hash",
        "engine_command_hash",
        "durable_position",
    }) |field| {
        const value = receipt.object.get(field) orelse return false;
        if (value != .string or value.string.len == 0) return false;
    }
    return true;
}

fn armedDispatch(raw: ?*anyopaque, context: transport.RequestContext) !transport.Response {
    const response = try Application.dispatch(raw, context);
    if (!arm_state.armed or arm_state.fired) return response;
    if (context.route != .command) return response;
    var scratch = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer scratch.deinit();
    const a = scratch.allocator();
    const request_id = (try requestIdOf(a, context.body)) orelse return response;
    if (!std.mem.eql(u8, request_id, arm_state.target_request_id)) return response;
    if (!(try responseOkWithReceipt(a, response.body))) return response;
    arm_state.fired = true;
    reportHeldAndHang(response.body);
}

const Running = struct {
    server: *transport.Server,
    application: *Application,
    done: std.atomic.Value(bool) = .init(false),
    failure: ?anyerror = null,
    fn run(self: *Running) void {
        self.server.run(.{ .context = self.application, .function = armedDispatch }) catch |err| {
            self.failure = err;
        };
        self.done.store(true, .release);
    }
};

fn requireArg(args: []const []const u8, name: []const u8) ![]const u8 {
    var i: usize = 1;
    while (i + 1 < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], name)) return args[i + 1];
    }
    return error.InvalidArguments;
}

fn hasArg(args: []const []const u8, name: []const u8) bool {
    for (args) |arg| if (std.mem.eql(u8, arg, name)) return true;
    return false;
}

// Short test-only modes reuse the real pending and receipt owners. They do not
// start a database or listener, and never clear an uncorrelated outcome.
fn pendingHelper(init: std.process.Init, args: []const []const u8) !void {
    const path = try requireArg(args, "--pending-dir");
    const binding = try rural.client_session.Session.load(init.gpa, init.io, try requireArg(args, "--profile"));
    if (hasArg(args, "--pending-save")) {
        const body = try Io.Dir.cwd().readFileAlloc(init.io, try requireArg(args, "--body"), init.gpa, .limited(8192));
        defer init.gpa.free(body);
        var command = try rural.client_pending.fromBodyVersion(init.gpa, binding.descriptor.store_id, body, 2);
        defer command.deinit(init.gpa);
        try rural.client_pending.save(init.gpa, init.io, path, &command);
    } else {
        var command = (try rural.client_pending.load(init.gpa, init.io, path)) orelse return error.MissingPending;
        defer command.deinit(init.gpa);
        var prepared = try binding.prepare(init.gpa, .command, command.body);
        defer prepared.deinit(init.gpa);
        const bytes = try Io.Dir.cwd().readFileAlloc(init.io, try requireArg(args, "--response"), init.gpa, .limited(8192));
        defer init.gpa.free(bytes);
        var response = try rural.client.decode(init.gpa, bytes, &prepared.request_id);
        defer response.deinit();
        const receipt = try rural.client_mutation.receipt(&command, &response);
        if (!receipt.replayed) return error.NotReplay;
        try rural.client_pending.clear(init.gpa, init.io, path, &command);
    }
    try Io.File.stdout().writeStreamingAll(init.io, "{\"ok\":true}\n");
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (hasArg(args, "--pending-save") or hasArg(args, "--pending-replay")) return pendingHelper(init, args);
    const tiny = hasArg(args, "--tiny-ubi");
    const parent_name = try requireArg(args, "--parent");
    const store_name = try requireArg(args, "--store");
    const event_fd = try std.fmt.parseInt(std.posix.fd_t, try requireArg(args, "--event-fd"), 10);
    const run_id = try requireArg(args, "--run-id");
    const target_request_id = try requireArg(args, "--target-request-id");
    if (run_id.len == 0 or run_id.len > 64) return error.InvalidArguments;
    if (target_request_id.len != 32) return error.InvalidArguments;

    arm_state = .{
        .event_fd = event_fd,
        .run_id = run_id,
        .target_request_id = target_request_id,
        .underlying = init.io,
        .armed = true,
    };

    const parent = try std.Io.Dir.cwd().openDir(init.io, parent_name, .{});
    defer parent.close(init.io);
    var db = try Database.open(init.gpa, init.io, parent, store_name, .{
        .state = if (tiny) .{ .max_receipts = 1024, .max_mutations = 16, .max_records_per_branch = 8, .max_branches = 2, .max_key_bytes = 1024, .max_value_bytes = 4096, .max_request_bytes = 8192 } else .{ .max_mutations = 128 },
        .journal = if (tiny) .{ .max_payload = 8192, .max_log_bytes = 65536 } else .{ .max_payload = 2 * 1024 * 1024, .max_log_bytes = 64 * 1024 * 1024 },
    });
    defer db.close();
    try profile.bootstrap(&db);
    const credentials = try profile.Credentials.generate(init.io);
    const token = std.fmt.bytesToHex(credentials.token, .lower);
    var server = try transport.Server.start(init.gpa, init.io, application_module.serveListener(&token, 0, &.{}));
    defer server.close();
    const store_dir = try parent.openDir(init.io, store_name, .{});
    defer store_dir.close(init.io);
    var recovery = try recovery_module.Recovery.init(init.gpa, init.io, store_dir);
    defer recovery.deinit();
    try profile.publish(init.gpa, init.io, store_dir, server.port(), (try db.status()).store_id, credentials);
    var application: Application = .{
        .database = &db,
        .session_id = credentials.session_id,
        .recovery = &recovery,
        .listener = &server,
    };
    if (tiny) application.maintained_index = .{ .collection = "notes", .generation = 7, .audit_limits = .{ .max_visited = 16, .max_entries = 128, .max_key_bytes = 65536 } };
    application.adoptCheckpointBaseline();
    application.commit_queue.setLimits(init.io, application_module.serve_admission);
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
    const endpoint = try std.fmt.allocPrint(init.gpa, "http://127.0.0.1:{d}\n", .{server.port()});
    defer init.gpa.free(endpoint);
    try std.Io.File.stdout().writeStreamingAll(init.io, endpoint);
    while (!stopping.load(.acquire) and !running.done.load(.acquire)) try std.Io.sleep(init.io, .fromMilliseconds(25), .awake);
    future.cancel(init.io);
    joined = true;
    if (running.failure) |err| if (err != error.Canceled) return err;
}
