//! Functional service admission refusal tests.
//! They measure no time and no load.
const std = @import("std");
const rural = @import("rural");
const Database = rural.database.Database;
const App = rural.service_application.Application;
const Server = rural.service_loopback.Server;
const Connection = rural.client_connection.Connection;
const Timestamp = std.Io.Clock.Timestamp;
const Value = std.json.Value;
const gpa = std.heap.smp_allocator;

const batch_events = 64;
const serve_options: rural.database.Options = .{ .state = .{ .max_mutations = 128 }, .journal = .{ .max_payload = 2 * 1024 * 1024, .max_log_bytes = 64 * 1024 * 1024 } };

const Load = struct {
    receipt_epoch: u64,
    store_hex: [32]u8,
    session_hex: [32]u8,
    pool: usize = 20_000,
    time_step_ms: i64 = 0,

    const Setup = enum(u8) { register_source = 0xe0, define_metric = 0xe1 };

    fn envelope(self: *const Load, a: std.mem.Allocator, id: [16]u8, branch: u64, head: ?u64, operation: []const u8, arguments: []const u8) ![]u8 {
        const expected = if (head) |h| try std.fmt.allocPrint(a, ",\"expected_head\":\"{d}\"", .{h}) else "";
        return std.fmt.allocPrint(a, "{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"receipt_epoch\":\"{d}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"{s},\"operation\":\"{s}\",\"arguments\":{s}}}", .{
            rural.product_contracts.protocol, self.store_hex, self.session_hex, self.receipt_epoch, std.fmt.bytesToHex(id, .lower), branch, expected, operation, arguments,
        });
    }

    fn setupCommand(self: *const Load, a: std.mem.Allocator, step: Setup, head: u64) ![]u8 {
        const arguments = switch (step) {
            .register_source => "{\"source_id\":\"one\",\"island_id\":\"island\"}",
            .define_metric => "{\"id\":\"count\",\"version\":\"1\",\"source_metric\":\"hits\",\"aggregation\":\"count\"}",
        };
        return self.envelope(a, @splat(@intFromEnum(step)), 2, head, @tagName(step), arguments);
    }

    fn ingestCommand(self: *const Load, a: std.mem.Allocator, id: [16]u8, batch: usize) ![]u8 {
        return self.envelope(a, id, 1, null, "ingest_events", try self.eventsArgs(a, batch));
    }

    fn eventsArgs(self: *const Load, a: std.mem.Allocator, batch: usize) ![]u8 {
        var out: std.Io.Writer.Allocating = .init(a);
        try out.writer.writeAll("{\"source_id\":\"one\",\"events\":[");
        for (0..batch_events) |j| {
            const identity = (batch * batch_events + j) % self.pool;
            if (j != 0) try out.writer.writeAll(",");
            try out.writer.print("{{\"event_id\":\"evt-{d:0>6}\",\"metric_id\":\"count\",\"metric_version\":\"1\",\"units\":\"1\",\"event_time_ms\":\"{d}\",\"kind\":\"raw\"}}", .{ identity, 1000 + @as(i64, @intCast(identity)) * self.time_step_ms });
        }
        try out.writer.writeAll("]}");
        return out.written();
    }
};

/// Owns a durable store, the loopback listener and the Application.
const Service = struct {
    io: std.Io,
    db: Database,
    recovery: rural.service_recovery.Recovery,
    store_dir: std.Io.Dir,
    server: Server,
    app: App,
    token: [64]u8,
    future: ?std.Io.Future(anyerror!void) = null,

    fn open(self: *Service, io: std.Io, parent: std.Io.Dir, name: []const u8) !void {
        self.io = io;
        self.db = try Database.open(gpa, io, parent, name, serve_options);
        errdefer self.db.close();
        try rural.service_profile.bootstrap(&self.db);
        self.store_dir = try parent.openDir(io, name, .{});
        self.recovery = try rural.service_recovery.Recovery.init(gpa, io, self.store_dir);
        var secret: [32]u8 = undefined;
        try io.randomSecure(&secret);
        self.token = std.fmt.bytesToHex(secret, .lower);
        self.server = try Server.start(gpa, io, rural.service_application.serveListener(&self.token, 0, &.{}));
        self.app = .{ .database = &self.db, .session_id = .{0x71} ** 16, .recovery = &self.recovery, .listener = &self.server };
        self.app.commit_queue.setLimits(io, rural.service_application.serve_admission);
        self.future = try io.concurrent(run, .{self});
    }
    fn run(self: *Service) anyerror!void {
        return self.server.run(.{ .context = &self.app, .function = App.dispatch });
    }
    fn connection(self: *Service) !Connection {
        const store = (try self.db.status()).store_id;
        return .{ .descriptor = .{ .endpoint_port = self.server.port(), .store_id = store, .session_id = self.app.session_id, .owner_token_file = "in-process" }, .expected_store = store, .expected_session = self.app.session_id, .bearer_token = &self.token };
    }
    fn stop(self: *Service) void {
        if (self.future) |*f| {
            f.cancel(self.io) catch {};
            self.future = null;
        }
        self.app.commit_queue.close(self.io);
        self.app.commit_queue.assertDrained(self.io);
        self.app.finishPeriodicCheckpoints();
        self.app.deinitLeases();
        self.server.close();
        self.recovery.deinit();
        self.store_dir.close(self.io);
        self.db.close();
    }
    /// Control-branch setup over HTTP: one source and one count metric.
    fn configure(self: *Service, conn: Connection, load: *const Load) !void {
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        const a = arena.allocator();
        for ([_]Load.Setup{ .register_source, .define_metric }) |step| {
            const head = (try self.db.branchInfo(2, (try self.db.status()).context)).head;
            const body = try load.setupCommand(a, step, head);
            const reply = try conn.send(a, self.io, .command, body, 10_000);
            const parsed = try std.json.parseFromSliceLeaky(Value, a, reply, .{});
            try std.testing.expect(parsed.object.get("ok").?.bool);
        }
    }
};

fn frameEnd(bytes: []const u8) ?usize {
    const end = std.mem.indexOf(u8, bytes, "\r\n\r\n") orelse return null;
    const marker = "Content-Length: ";
    const at = std.mem.indexOf(u8, bytes[0..end], marker) orelse return null;
    const line_end = std.mem.indexOfPos(u8, bytes, at, "\r\n").?;
    const length = std.fmt.parseInt(usize, bytes[at + marker.len .. line_end], 10) catch return null;
    return if (bytes.len >= end + 4 + length) end + 4 + length else null;
}

fn sendCommand(conn: Connection, io: std.Io, body: []const u8) anyerror![]u8 {
    return conn.send(gpa, io, .command, body, 10_000);
}

/// One raw HTTP/1.1 exchange on a caller-owned keep-alive stream.
fn rawExchange(io: std.Io, stream: std.Io.net.Stream, a: std.mem.Allocator, request: []const u8) ![]u8 {
    var writer = stream.writer(io, &.{});
    try writer.interface.writeAll(request);
    var reader = stream.reader(io, &.{});
    var buffer: std.array_list.Managed(u8) = .init(a);
    var chunk: [8192]u8 = undefined;
    while (frameEnd(buffer.items) == null) {
        var target = [_][]u8{&chunk};
        const count = try reader.interface.readVec(&target);
        if (count == 0) return error.EndOfStream;
        try buffer.appendSlice(chunk[0..count]);
    }
    return buffer.items;
}

test "admission request codec preserves setup and ingestion identity and head policy" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const load: Load = .{ .store_hex = "ab".* ** 16, .session_hex = "cd".* ** 16, .receipt_epoch = 37 };
    const id = "\n\x1b\"".* ++ [_]u8{0x6b} ** 13;
    const Case = struct { body: []const u8, operation: []const u8, id_hex: []const u8, branch: []const u8, head: ?[]const u8 };
    const cases = [_]Case{
        .{ .body = try load.setupCommand(a, .register_source, 0), .operation = "register_source", .id_hex = "e0" ** 16, .branch = "2", .head = "0" },
        .{ .body = try load.setupCommand(a, .define_metric, 19), .operation = "define_metric", .id_hex = "e1" ** 16, .branch = "2", .head = "19" },
        .{ .body = try load.ingestCommand(a, id, 3), .operation = "ingest_events", .id_hex = "0a1b22" ++ "6b" ** 13, .branch = "1", .head = null },
    };
    for (cases) |case| {
        const root = try std.json.parseFromSliceLeaky(Value, a, case.body, .{});
        const obj = root.object;
        try rural.product_wire.protocolMatches(obj.get("protocol").?.string);
        try std.testing.expect(std.mem.eql(u8, "ab" ** 16, obj.get("store_id").?.string));
        try std.testing.expect(std.mem.eql(u8, "cd" ** 16, obj.get("session_id").?.string));
        try std.testing.expect(std.mem.eql(u8, "37", obj.get("receipt_epoch").?.string));
        try std.testing.expect(std.mem.eql(u8, case.id_hex, obj.get("request_id").?.string));
        try std.testing.expect(std.mem.eql(u8, case.operation, obj.get("operation").?.string));
        try std.testing.expect(std.mem.eql(u8, case.branch, obj.get("branch_id").?.string));
        if (case.head) |head| {
            try std.testing.expect(std.mem.eql(u8, head, obj.get("expected_head").?.string));
        } else {
            try std.testing.expect(!obj.contains("expected_head"));
        }
    }
}

test "admission refusal is HTTP 503 with Retry-After on a kept-alive connection and the same identity later commits" {
    var runtime: std.Io.Threaded = .init(gpa, .{ .concurrent_limit = .limited(64) });
    defer runtime.deinit();
    const io = runtime.io();
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var service: Service = undefined;
    try service.open(io, tmp.dir, "admission");
    defer service.stop();
    const conn = try service.connection();
    const status = try service.db.status();
    const load: Load = .{
        .store_hex = std.fmt.bytesToHex(status.store_id, .lower),
        .session_hex = std.fmt.bytesToHex(service.app.session_id, .lower),
        .receipt_epoch = status.receipt_epoch,
    };
    try service.configure(conn, &load);
    // Two queued jobs and no wait shedding keep the fixture deterministic.
    service.app.commit_queue.setLimits(io, .{ .jobs = 2, .bytes = 2 * 1024 * 1024 });
    var bodies: [4][]u8 = undefined;
    for (&bodies, 0..) |*body, batch| {
        var id: [16]u8 = .{0x6b} ** 16;
        id[0] = @intCast(batch);
        body.* = try load.ingestCommand(a, id, batch);
    }

    // Hold the application gate: the leader blocks inside the handler and two
    // more commands fill the queue to its limit.
    service.app.gate.lockUncancelable(io);
    var gate_held = true;
    defer if (gate_held) service.app.gate.unlock(io);
    var inflight: [3]std.Io.Future(anyerror![]u8) = undefined;
    for (&inflight, 0..) |*future, index| {
        future.* = try io.concurrent(sendCommand, .{ conn, io, bodies[index] });
        const end = Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(5) });
        while (true) {
            const s = service.app.commit_queue.status(io);
            if (s.active_jobs == 1 and s.pending_jobs == index) break;
            if (Timestamp.compare(.now(io, .awake), .gte, end)) return error.TestTimeout;
            try std.Io.sleep(io, .fromMilliseconds(1), .awake);
        }
    }

    const address: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = service.server.port() } };
    const stream = try address.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    const request = try std.fmt.allocPrint(a, "POST /v1/command HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nAuthorization: Bearer {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: keep-alive\r\n\r\n{s}", .{ service.server.port(), &service.token, bodies[3].len, bodies[3] });
    const refused = try rawExchange(io, stream, a, request);
    try std.testing.expect(std.mem.startsWith(u8, refused, "HTTP/1.1 503 "));
    try std.testing.expect(std.mem.indexOf(u8, refused, "\r\nRetry-After: ") != null);
    try std.testing.expect(std.mem.indexOf(u8, refused, "Connection: close") == null);
    const refused_json = try std.json.parseFromSliceLeaky(Value, a, refused[std.mem.indexOf(u8, refused, "\r\n\r\n").? + 4 ..], .{});
    const failure = refused_json.object.get("error").?.object;
    try std.testing.expectEqualStrings("busy", failure.get("code").?.string);
    try std.testing.expect(failure.get("rejection_proven").?.bool);
    try std.testing.expectEqualStrings("same_identity", failure.get("retry").?.string);
    const hint = try std.fmt.parseInt(u64, failure.get("retry_after_ms").?.string, 10);
    try std.testing.expect(hint >= 5 and hint <= 1000);
    try std.testing.expectEqualStrings(std.fmt.bytesToHex([_]u8{3} ++ [_]u8{0x6b} ** 15, .lower)[0..], refused_json.object.get("request_id").?.string);
    try std.testing.expectEqual(@as(u64, 1), service.app.commit_queue.status(io).refused);

    service.app.gate.unlock(io);
    gate_held = false;
    for (&inflight) |*future| {
        const reply = try future.await(io);
        defer gpa.free(reply);
        try std.testing.expect((try std.json.parseFromSliceLeaky(Value, a, try a.dupe(u8, reply), .{})).object.get("ok").?.bool);
    }
    // Same connection, same identity: nothing executed before, so this is a
    // first commit rather than a receipt replay.
    const retried = try rawExchange(io, stream, a, request);
    try std.testing.expect(std.mem.startsWith(u8, retried, "HTTP/1.1 200 "));
    const committed = try std.json.parseFromSliceLeaky(Value, a, retried[std.mem.indexOf(u8, retried, "\r\n\r\n").? + 4 ..], .{});
    try std.testing.expect(committed.object.get("ok").?.bool);
    try std.testing.expect(!committed.object.get("result").?.object.get("replayed").?.bool);

    // Status exposes admission and resource metrics.
    const status_reply = try conn.send(a, io, .status, "{}", 10_000);
    const status_json = try std.json.parseFromSliceLeaky(Value, a, status_reply, .{});
    const admission = status_json.object.get("result").?.object.get("admission").?.object;
    try std.testing.expectEqualStrings("1", admission.get("refused").?.string);
    try std.testing.expectEqualStrings("2", admission.get("limit_jobs").?.string);
    try std.testing.expectEqualStrings("16", status_json.object.get("result").?.object.get("resources").?.object.get("workers").?.string);
}
