//! Timing/load service evidence. Excluded from the functional lane.
//! P26 service load harness slice. Drives the real loopback HTTP listener with
//! the `serve` listener and admission settings (16 workers, backlog 128, 12
//! queued jobs, 50 ms queue wait) and concurrent owner producers sending
//! head-free 64-event `ingest_events` batches over persistent connections,
//! built from the fixed 20,000-identity recipe. A 4x-baseline regression, a
//! short L06 smoke, an unpaced saturation probe and a deterministic HTTP 503
//! admission case. The calibrated L04 run and the 10-minute L06 soak use the
//! separate-process driver (tools/prototype/service_driver.zig).
const std = @import("std");
const rural = @import("rural");
const Database = rural.database.Database;
const App = rural.service_application.Application;
const Server = rural.service_loopback.Server;
const Connection = rural.client_connection.Connection;
const Session = rural.client_connection.Session;
const Timestamp = std.Io.Clock.Timestamp;
const Value = std.json.Value;
const gpa = std.heap.smp_allocator;

const batch_events = 64;
const serve_options: rural.database.Options = .{ .state = .{ .max_mutations = 128 }, .journal = .{ .max_payload = 2 * 1024 * 1024, .max_log_bytes = 64 * 1024 * 1024 } };

fn elapsedMs(io: std.Io, start: Timestamp) u64 {
    return @intCast(@divTrunc(start.durationTo(Timestamp.now(io, .awake)).raw.nanoseconds, std.time.ns_per_ms));
}
fn elapsedNs(io: std.Io, start: Timestamp) u64 {
    return @intCast(start.durationTo(Timestamp.now(io, .awake)).raw.nanoseconds);
}
fn maxRss() u64 {
    return @intCast(std.posix.getrusage(std.posix.rusage.SELF).maxrss);
}

const Counter = std.atomic.Value(u64);

const Route = rural.client_connection.Route;
const quoted = "\"{f}\"";

fn expectText(expected: []const u8, actual: []const u8) !void {
    if (std.mem.eql(u8, expected, actual)) return;
    std.debug.print("expected " ++ quoted ++ ", found " ++ quoted ++ "\n", .{ std.zig.fmtString(expected), std.zig.fmtString(actual) });
    return error.TestExpectedEqual;
}

const Request = struct {
    route: Route,
    body: []const u8,

    fn send(self: Request, transport: anytype, a: std.mem.Allocator, timeout_ms: u32) ![]u8 {
        return transport.send(a, self.route, self.body, timeout_ms);
    }
};

/// Binds both transports and their request codec to one store status.
const FixtureClient = struct {
    connection: Connection,
    io: std.Io,
    codec: RequestCodec,

    fn send(self: FixtureClient, a: std.mem.Allocator, route: Route, body: []const u8, timeout_ms: u32) ![]u8 {
        return self.connection.send(a, self.io, route, body, timeout_ms);
    }
};

const RequestCodec = struct {
    store_hex: [32]u8,
    session_hex: [32]u8,
    receipt_epoch: u64,

    fn init(status: rural.database.Status, session_id: [16]u8) RequestCodec {
        return .{
            .store_hex = std.fmt.bytesToHex(status.store_id, .lower),
            .session_hex = std.fmt.bytesToHex(session_id, .lower),
            .receipt_epoch = status.receipt_epoch,
        };
    }

    fn envelope(self: RequestCodec, a: std.mem.Allocator, comptime route: Route, id: [16]u8, branch: u64, head: ?u64, comptime operation: []const u8, arguments: []const u8) !Request {
        var out: std.Io.Writer.Allocating = .init(a);
        try out.writer.print("{{\"protocol\":\"{s}\",\"store_id\":\"{s}\",\"session_id\":\"{s}\",\"request_id\":\"{s}\",\"branch_id\":\"{d}\"", .{
            rural.product_contracts.protocol, self.store_hex, self.session_hex, std.fmt.bytesToHex(id, .lower), branch,
        });
        if (route == .command) try out.writer.print(",\"receipt_epoch\":\"{d}\"", .{self.receipt_epoch});
        if (head) |h| try out.writer.print(",\"expected_head\":\"{d}\"", .{h});
        try out.writer.print(",\"operation\":\"{s}\",\"arguments\":{s}}}", .{ operation, arguments });
        return .{ .route = route, .body = out.written() };
    }

    const Setup = enum { register_source, define_metric };

    fn setup(self: RequestCodec, a: std.mem.Allocator, step: Setup, head: u64) !Request {
        return switch (step) {
            .register_source => self.envelope(a, .command, .{0xe0} ** 16, 2, head, "register_source", "{\"source_id\":\"one\",\"island_id\":\"island\"}"),
            .define_metric => self.envelope(a, .command, .{0xe1} ** 16, 2, head, "define_metric", "{\"id\":\"count\",\"version\":\"1\",\"source_metric\":\"hits\",\"aggregation\":\"count\"}"),
        };
    }

    fn eventBatch(self: RequestCodec, a: std.mem.Allocator, batch: usize, pool: usize, time_step_ms: i64) !Request {
        var out: std.Io.Writer.Allocating = .init(a);
        try out.writer.writeAll("{\"source_id\":\"one\",\"events\":[");
        for (0..batch_events) |j| {
            const identity = (batch * batch_events + j) % pool;
            if (j != 0) try out.writer.writeAll(",");
            try out.writer.print("{{\"event_id\":\"evt-{d:0>6}\",\"metric_id\":\"count\",\"metric_version\":\"1\",\"units\":\"1\",\"event_time_ms\":\"{d}\",\"kind\":\"raw\"}}", .{ identity, 1000 + @as(i64, @intCast(identity)) * time_step_ms });
        }
        try out.writer.writeAll("]}");
        var id: [16]u8 = .{0x5a} ** 16;
        std.mem.writeInt(u32, id[0..4], @intCast(batch), .little);
        return self.envelope(a, .command, id, 1, null, "ingest_events", out.written());
    }

    fn analytics(self: RequestCodec, a: std.mem.Allocator, id_seed: u64, start_ms: i64, end_ms: i64) !Request {
        var id: [16]u8 = .{0x3c} ** 16;
        std.mem.writeInt(u64, id[0..8], id_seed, .little);
        const args = try std.fmt.allocPrint(a, "{{\"metric_id\":\"count\",\"metric_version\":\"1\",\"island_id\":\"island\",\"required_sources\":[\"one\"],\"as_of_ms\":\"{d}\",\"start_ms\":\"{d}\",\"end_ms\":\"{d}\"}}", .{ end_ms, start_ms, end_ms });
        return self.envelope(a, .query, id, 1, null, "analytics", args);
    }

    fn backup(self: RequestCodec, a: std.mem.Allocator, tick: u64) !Request {
        var id: [16]u8 = .{0xb0} ** 16;
        id[15] = @intCast(tick);
        return self.envelope(a, .command, id, 1, null, "backup", "{}");
    }
};

const Load = struct {
    io: std.Io,
    app: *App,
    client: FixtureClient,
    start: Timestamp,
    due_ms: []const u64,
    pool: usize,
    time_step_ms: i64,
    next: std.atomic.Value(usize) = .init(0),
    accepted: Counter = .init(0),
    duplicates: Counter = .init(0),
    acked_batches: Counter = .init(0),
    replayed_acks: Counter = .init(0),
    stale_rebases: Counter = .init(0),
    busy: Counter = .init(0),
    http_rejections: Counter = .init(0),
    transport_errors: Counter = .init(0),
    reconnects: Counter = .init(0),
    deadline: Counter = .init(0),
    unexpected: Counter = .init(0),
    last_ack_ms: Counter = .init(0),
    max_pending_jobs: Counter = .init(0),
    command_requests: Counter = .init(0),
    command_bytes: Counter = .init(0),
    batch_bytes: Counter = .init(0),
    service_ns: []u64,
    offered_ns: []u64,

    /// Exchanges over HTTP with the heap allocator (Connection.send reserves a
    /// 1 MiB reply buffer per call) and copies the body into the caller arena.
    fn exchange(self: *Load, a: std.mem.Allocator, request: Request) ![]u8 {
        const bytes = try request.send(self.client, gpa, 10_000);
        defer gpa.free(bytes);
        return a.dupe(u8, bytes);
    }

    /// One persistent keep-alive connection per producer; reopened after the
    /// server closes it (request, idle or lifetime cap) or an exchange fails.
    /// A reused connection the server already closed idle is retried once on
    /// a fresh one with the same body, as HTTP clients do for idempotent
    /// requests; that is a reconnect, not a transport error.
    fn persistent(self: *Load, a: std.mem.Allocator, session: *?Session, request: Request) ![]u8 {
        if (session.* != null and session.*.?.closed) session.* = null;
        const reused = session.* != null;
        if (session.* == null) session.* = try Session.openTimed(gpa, self.io, self.client.connection, 10_000);
        return request.send(&session.*.?, a, 10_000) catch |err| {
            session.* = null; // send closed it
            if (!reused or err == error.DeadlineExceeded) return err;
            _ = self.reconnects.fetchAdd(1, .monotonic);
            session.* = try Session.openTimed(gpa, self.io, self.client.connection, 10_000);
            return request.send(&session.*.?, a, 10_000) catch |retry_err| {
                session.* = null;
                return retry_err;
            };
        };
    }

    fn sampleQueue(self: *Load) void {
        const s = self.app.commit_queue.status(self.io);
        _ = self.max_pending_jobs.fetchMax(s.pending_jobs + s.active_jobs, .monotonic);
    }

    /// Delivers one scheduled head-free batch: unknown outcomes and proven busy
    /// refusals (HTTP 503) resend the identical body with the same identity.
    fn deliver(self: *Load, a: std.mem.Allocator, session: *?Session, batch: usize) !void {
        const request = try self.client.codec.eventBatch(a, batch, self.pool, self.time_step_ms);
        _ = self.batch_bytes.fetchAdd(request.body.len, .monotonic);
        const first_send = Timestamp.now(self.io, .awake);
        var attempts: usize = 0;
        while (attempts < 10_000) : (attempts += 1) {
            self.sampleQueue();
            _ = self.command_requests.fetchAdd(1, .monotonic);
            _ = self.command_bytes.fetchAdd(request.body.len, .monotonic);
            const reply = self.persistent(a, session, request) catch |err| {
                switch (err) {
                    error.HttpStatus => _ = self.http_rejections.fetchAdd(1, .monotonic),
                    error.DeadlineExceeded => _ = self.deadline.fetchAdd(1, .monotonic),
                    else => _ = self.transport_errors.fetchAdd(1, .monotonic),
                }
                try std.Io.sleep(self.io, .fromMilliseconds(2), .awake);
                continue;
            };
            const parsed = try std.json.parseFromSliceLeaky(Value, a, reply, .{});
            const object = parsed.object;
            if (object.get("ok").?.bool) {
                const result = object.get("result").?.object;
                _ = self.accepted.fetchAdd(try std.fmt.parseInt(u64, result.get("accepted").?.string, 10), .monotonic);
                _ = self.duplicates.fetchAdd(try std.fmt.parseInt(u64, result.get("duplicates").?.string, 10), .monotonic);
                if (result.get("replayed").?.bool) _ = self.replayed_acks.fetchAdd(1, .monotonic);
                _ = self.acked_batches.fetchAdd(1, .monotonic);
                self.service_ns[batch] = elapsedNs(self.io, first_send);
                const now_ms = elapsedMs(self.io, self.start);
                self.offered_ns[batch] = (now_ms -| self.due_ms[batch]) * std.time.ns_per_ms;
                _ = self.last_ack_ms.fetchMax(now_ms, .monotonic);
                return;
            }
            const failure = object.get("error").?.object;
            const code = failure.get("code").?.string;
            if (std.mem.eql(u8, code, "busy") and failure.get("rejection_proven").?.bool) {
                _ = self.busy.fetchAdd(1, .monotonic);
                const hint = try std.fmt.parseInt(u64, failure.get("retry_after_ms").?.string, 10);
                var noise: [1]u8 = undefined;
                self.io.random(&noise);
                try std.Io.sleep(self.io, .fromMilliseconds(@intCast(@max(1, hint / 2 + hint * noise[0] / 255))), .awake);
            } else if (std.mem.eql(u8, code, "deadline_exceeded")) {
                _ = self.deadline.fetchAdd(1, .monotonic);
            } else {
                _ = self.unexpected.fetchAdd(1, .monotonic);
                std.debug.print("service-load unexpected rejection: " ++ quoted ++ "\n", .{std.zig.fmtString(reply)});
                return error.UnexpectedRejection;
            }
        }
        return error.DeliveryStarved;
    }

    fn worker(self: *Load) anyerror!void {
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        var session: ?Session = null;
        defer if (session) |*s| s.close();
        while (true) {
            const batch = self.next.fetchAdd(1, .monotonic);
            if (batch >= self.due_ms.len) return;
            const now_ms = elapsedMs(self.io, self.start);
            if (now_ms < self.due_ms[batch]) try std.Io.sleep(self.io, .fromMilliseconds(@intCast(self.due_ms[batch] - now_ms)), .awake);
            try self.deliver(arena.allocator(), &session, batch);
            _ = arena.reset(.retain_capacity);
        }
    }

    fn analytics(self: *Load, a: std.mem.Allocator, id_seed: u64, start_ms: i64, end_ms: i64) ![]const u8 {
        const reply = try self.exchange(a, try self.client.codec.analytics(a, id_seed, start_ms, end_ms));
        const parsed = try std.json.parseFromSliceLeaky(Value, a, reply, .{});
        if (!parsed.object.get("ok").?.bool) {
            std.debug.print("service-load analytics rejected: " ++ quoted ++ "\n", .{std.zig.fmtString(reply)});
            return error.AnalyticsRejected;
        }
        return parsed.object.get("result").?.object.get("value").?.string;
    }
};

const Distribution = struct { samples: usize, p50: u64, p95: u64, p99: u64, max: u64 };
fn distribution(samples: []u64) Distribution {
    std.mem.sort(u64, samples, {}, std.sort.asc(u64));
    const pick = struct {
        fn at(sorted: []const u64, per_mille: usize) u64 {
            const rank = (sorted.len * per_mille + 999) / 1000;
            return sorted[@max(rank, 1) - 1];
        }
    }.at;
    return .{ .samples = samples.len, .p50 = pick(samples, 500), .p95 = pick(samples, 950), .p99 = pick(samples, 990), .max = samples[samples.len - 1] };
}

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
    fn client(self: *Service) !FixtureClient {
        const status = try self.db.status();
        return .{
            .io = self.io,
            .codec = RequestCodec.init(status, self.app.session_id),
            .connection = .{
                .descriptor = .{ .endpoint_port = self.server.port(), .store_id = status.store_id, .session_id = self.app.session_id, .owner_token_file = "in-process" },
                .expected_store = status.store_id,
                .expected_session = self.app.session_id,
                .bearer_token = &self.token,
            },
        };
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
    fn configure(self: *Service, fixture: FixtureClient) !void {
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        const a = arena.allocator();
        for ([_]RequestCodec.Setup{ .register_source, .define_metric }) |step| {
            const head = (try self.db.branchInfo(2, (try self.db.status()).context)).head;
            const request = try fixture.codec.setup(a, step, head);
            const reply = try request.send(fixture, a, 10_000);
            const parsed = try std.json.parseFromSliceLeaky(Value, a, reply, .{});
            try std.testing.expect(parsed.object.get("ok").?.bool);
        }
    }
};

fn journalBytes(io: std.Io, dir: std.Io.Dir) !u64 {
    return (try dir.statFile(io, "journal.log", .{})).size; // storage/journal.zig file_name
}

fn schedule(a: std.mem.Allocator, phases: []const [2]u64) ![]u64 {
    var due = std.array_list.Managed(u64).init(a);
    var offset: u64 = 0;
    for (phases) |phase| {
        var t: u64 = 0;
        while (t < phase[0]) : (t += phase[1]) try due.append(offset + t);
        offset += phase[0];
    }
    return due.items;
}

fn runWorkers(load: *Load, count: usize) !void {
    var futures: [16]std.Io.Future(anyerror!void) = undefined;
    for (futures[0..count]) |*f| f.* = try load.io.concurrent(Load.worker, .{load});
    var first: ?anyerror = null;
    for (futures[0..count]) |*f| f.await(load.io) catch |err| {
        if (first == null) first = err;
    };
    if (first) |err| return err;
}

test "mixed load request codec records setup, event batch, analytics and backup" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var status = std.mem.zeroes(rural.database.Status);
    status.store_id = .{0xab} ** 16;
    status.receipt_epoch = 37;
    const codec = RequestCodec.init(status, .{0xcd} ** 16);

    const Recorder = struct {
        requests: std.ArrayList(Request) = .empty,

        fn send(self: *@This(), alloc: std.mem.Allocator, route: Route, body: []const u8, _: u32) ![]u8 {
            try self.requests.append(alloc, .{ .route = route, .body = body });
            return &.{};
        }
    };
    var recorder: Recorder = .{};
    const requests = [_]Request{
        try codec.setup(a, .register_source, 17),
        try codec.setup(a, .define_metric, 19),
        try codec.eventBatch(a, 0x0103, 3, 7),
        try codec.analytics(a, 0x0102, -50, 950),
        try codec.backup(a, 15),
    };
    for (requests) |request| _ = try request.send(&recorder, a, 10_000);

    const prefix =
        \\{"protocol":"rural.prototype/2","store_id":"abababababababababababababababab","session_id":"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd","request_id":"
    ;
    const zero =
        \\{"event_id":"evt-000000","metric_id":"count","metric_version":"1","units":"1","event_time_ms":"1000","kind":"raw"}
    ;
    const one =
        \\{"event_id":"evt-000001","metric_id":"count","metric_version":"1","units":"1","event_time_ms":"1007","kind":"raw"}
    ;
    const two =
        \\{"event_id":"evt-000002","metric_id":"count","metric_version":"1","units":"1","event_time_ms":"1014","kind":"raw"}
    ;
    const expected = [_]Request{
        .{ .route = .command, .body = prefix ++
            \\e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0","branch_id":"2","receipt_epoch":"37","expected_head":"17","operation":"register_source","arguments":{"source_id":"one","island_id":"island"}}
        },
        .{ .route = .command, .body = prefix ++
            \\e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1","branch_id":"2","receipt_epoch":"37","expected_head":"19","operation":"define_metric","arguments":{"id":"count","version":"1","source_metric":"hits","aggregation":"count"}}
        },
        .{ .route = .command, .body = prefix ++
            \\030100005a5a5a5a5a5a5a5a5a5a5a5a","branch_id":"1","receipt_epoch":"37","operation":"ingest_events","arguments":{"source_id":"one","events":[
        ++ (one ++ "," ++ two ++ "," ++ zero ++ ",") ** 21 ++ one ++ "]}}" },
        .{ .route = .query, .body = prefix ++
            \\02010000000000003c3c3c3c3c3c3c3c","branch_id":"1","operation":"analytics","arguments":{"metric_id":"count","metric_version":"1","island_id":"island","required_sources":["one"],"as_of_ms":"950","start_ms":"-50","end_ms":"950"}}
        },
        .{ .route = .command, .body = prefix ++
            \\b0b0b0b0b0b0b0b0b0b0b0b0b0b0b00f","branch_id":"1","receipt_epoch":"37","operation":"backup","arguments":{}}
        },
    };
    try std.testing.expectEqual(expected.len, recorder.requests.items.len);
    for (expected, recorder.requests.items) |want, got| {
        try std.testing.expectEqual(want.route, got.route);
        try expectText(want.body, got.body);
    }

    const diagnostic = try std.fmt.allocPrint(a, quoted, .{std.zig.fmtString("line\n\x1b\"")});
    try std.testing.expect(std.mem.eql(u8, diagnostic,
        \\"line\n\x1b\""
    ));
}

test "L04 regression 4x baseline for 30 s head-free with exact drain and restart" {
    var runtime: std.Io.Threaded = .init(gpa, .{ .concurrent_limit = .limited(128) });
    defer runtime.deinit();
    const io = runtime.io();
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var service: Service = undefined;
    try service.open(io, tmp.dir, "l04");
    var stopped = false;
    defer if (!stopped) service.stop();
    const client = try service.client();
    try service.configure(client);

    // Baseline 500 events/s = one 64-event batch per 128 ms; 4x = per 32 ms.
    const due = try schedule(a, &.{ .{ 5_000, 128 }, .{ 30_000, 32 }, .{ 10_000, 128 } });
    const offered_end_ms: u64 = 45_000;
    const producers = 8;
    var load: Load = .{ .io = io, .app = &service.app, .client = client, .start = undefined, .due_ms = due, .pool = 20_000, .time_step_ms = 0, .service_ns = try a.alloc(u64, due.len), .offered_ns = try a.alloc(u64, due.len) };
    const rss_before = maxRss();
    load.start = Timestamp.now(io, .awake);
    try runWorkers(&load, producers);
    const finished_ms = elapsedMs(io, load.start);
    const drain_ms = load.last_ack_ms.load(.acquire) -| offered_end_ms;
    const rss_after = maxRss();
    const journal_after = try journalBytes(io, service.store_dir);

    const offered_events: u64 = due.len * batch_events;
    try std.testing.expectEqual(@as(u64, due.len), load.acked_batches.load(.acquire));
    try std.testing.expectEqual(@as(u64, 20_000), load.accepted.load(.acquire));
    try std.testing.expectEqual(offered_events - 20_000, load.duplicates.load(.acquire));
    try std.testing.expectEqual(@as(u64, 0), load.unexpected.load(.acquire));
    try expectText("20000", try load.analytics(a, 1, 0, 2_000));
    const queue = service.app.commit_queue.status(io);
    try std.testing.expectEqual(@as(usize, 0), queue.pending_jobs + queue.active_jobs);

    // Phase split of per-batch latencies: baseline, overload, recovery.
    const base_n = 40; // ceil(5000/128)
    const over_n = 938; // ceil(30000/32)
    try std.testing.expectEqual(@as(usize, base_n + over_n + 79), due.len);
    const phases = [_]struct { name: []const u8, lo: usize, hi: usize }{ .{ .name = "baseline", .lo = 0, .hi = base_n }, .{ .name = "overload4x", .lo = base_n, .hi = base_n + over_n }, .{ .name = "recovery", .lo = base_n + over_n, .hi = due.len } };
    for (phases) |phase| {
        const s = distribution(try a.dupe(u64, load.service_ns[phase.lo..phase.hi]));
        const o = distribution(try a.dupe(u64, load.offered_ns[phase.lo..phase.hi]));
        std.debug.print("L04 evidence phase={f} batches={d} service_ns p50={d} p95={d} p99={d} max={d}; offered_lateness_ns p50={d} p95={d} p99={d} max={d}\n", .{ std.zig.fmtString(phase.name), s.samples, s.p50, s.p95, s.p99, s.max, o.p50, o.p95, o.p99, o.max });
    }
    try std.testing.expectEqual(@as(u64, 0), load.stale_rebases.load(.acquire));
    try std.testing.expectEqual(@as(u64, 0), load.transport_errors.load(.acquire) + load.http_rejections.load(.acquire));
    std.debug.print("L04 evidence totals: producers={d} server_workers=16 batches={d} offered_events={d} accepted={d} duplicates={d} replayed_acks={d} stale_rebases={d} busy={d} http_rejections={d} transport_errors={d} reconnects={d} deadline={d} max_queue_depth={d} command_requests={d} command_bytes={d} batch_bytes={d} finished_ms={d} drain_ms={d} maxrss_before={d} maxrss_after={d} journal_bytes={d}\n", .{ producers, due.len, offered_events, load.accepted.load(.acquire), load.duplicates.load(.acquire), load.replayed_acks.load(.acquire), load.stale_rebases.load(.acquire), load.busy.load(.acquire), load.http_rejections.load(.acquire), load.transport_errors.load(.acquire), load.reconnects.load(.acquire), load.deadline.load(.acquire), load.max_pending_jobs.load(.acquire), load.command_requests.load(.acquire), load.command_bytes.load(.acquire), load.batch_bytes.load(.acquire), finished_ms, drain_ms, rss_before, rss_after, journal_after });

    // Restart: stop listener and queue, reopen durable store, exact totals.
    const sequence = (try service.db.status()).sequence;
    service.stop();
    stopped = true;
    var reopened: Service = undefined;
    try reopened.open(io, tmp.dir, "l04");
    defer reopened.stop();
    try std.testing.expectEqual(sequence, (try reopened.db.status()).sequence);
    var after: Load = load;
    after.client = try reopened.client();
    after.app = &reopened.app;
    try expectText("20000", try after.analytics(a, 2, 0, 2_000));
}

test "L06 groundwork short cyclic soak smoke with backups rolling window and sampling" {
    var runtime: std.Io.Threaded = .init(gpa, .{ .concurrent_limit = .limited(128) });
    defer runtime.deinit();
    const io = runtime.io();
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var service: Service = undefined;
    try service.open(io, tmp.dir, "l06");
    var stopped = false;
    defer if (!stopped) service.stop();
    const client = try service.client();
    try service.configure(client);

    // 20 s at baseline cycling a 5,000-identity pool (first ~10 s novel, then
    // replays). Event time advances 2 ms per identity so the pool spans 10 s.
    const due = try schedule(a, &.{.{ 20_000, 128 }});
    var load: Load = .{ .io = io, .app = &service.app, .client = client, .start = undefined, .due_ms = due, .pool = 5_000, .time_step_ms = 2, .service_ns = try a.alloc(u64, due.len), .offered_ns = try a.alloc(u64, due.len) };
    load.start = Timestamp.now(io, .awake);
    var producers = try io.concurrent(runWorkers, .{ &load, 2 });

    // Sampler: every 1 s a rolling 5 s window over event time; every 5 s an
    // HTTP backup plus RSS/journal/queue samples.
    var window_values = std.array_list.Managed(u64).init(a);
    var backups: usize = 0;
    var samples = std.array_list.Managed([3]u64).init(a);
    var tick: u64 = 1;
    while (tick <= 20) : (tick += 1) {
        const target = tick * 1000;
        const now_ms = elapsedMs(io, load.start);
        if (now_ms < target) try std.Io.sleep(io, .fromMilliseconds(@intCast(target - now_ms)), .awake);
        const end_ms: i64 = 1000 + @as(i64, @intCast(target));
        try window_values.append(try std.fmt.parseInt(u64, try load.analytics(a, 100 + tick, end_ms - 5000, end_ms), 10));
        load.sampleQueue();
        if (tick % 5 == 0) {
            const request = try client.codec.backup(a, tick);
            const reply = try request.send(client, a, 30_000);
            const parsed = try std.json.parseFromSliceLeaky(Value, a, reply, .{});
            if (!parsed.object.get("ok").?.bool) std.debug.print("L06 backup rejected: " ++ quoted ++ "\n", .{std.zig.fmtString(reply)}) else backups += 1;
            try samples.append(.{ maxRss(), try journalBytes(io, service.store_dir), load.max_pending_jobs.load(.acquire) });
        }
    }
    try producers.await(io);
    const drain_ms = load.last_ack_ms.load(.acquire) -| 20_000;

    try std.testing.expectEqual(@as(u64, due.len), load.acked_batches.load(.acquire));
    try std.testing.expectEqual(@as(u64, 5_000), load.accepted.load(.acquire));
    try std.testing.expectEqual(@as(u64, due.len * batch_events - 5_000), load.duplicates.load(.acquire));
    try std.testing.expect(backups >= 3);
    // Rolling window: populated while novel identities arrive, then expires to
    // zero once event time moves past the pool while replays continue.
    var peak: u64 = 0;
    for (window_values.items) |v| peak = @max(peak, v);
    try std.testing.expect(peak > 0);
    try std.testing.expectEqual(@as(u64, 0), window_values.items[window_values.items.len - 1]);
    try expectText("5000", try load.analytics(a, 999, 0, 20_000));
    const queue = service.app.commit_queue.status(io);
    try std.testing.expectEqual(@as(usize, 0), queue.pending_jobs + queue.active_jobs);

    var window_text: std.Io.Writer.Allocating = .init(a);
    for (window_values.items) |v| try window_text.writer.print("{d},", .{v});
    var sample_text: std.Io.Writer.Allocating = .init(a);
    for (samples.items) |s| try sample_text.writer.print("[rss={d} journal={d} maxq={d}]", .{ s[0], s[1], s[2] });
    const s = distribution(try a.dupe(u64, load.service_ns));
    std.debug.print("L06 smoke evidence: duration_ms=20000 batches={d} accepted={d} duplicates={d} stale_rebases={d} backups={d} drain_ms={d} service_ns p50={d} p95={d} p99={d} max={d} window_values={f} samples={f}\n", .{ due.len, load.accepted.load(.acquire), load.duplicates.load(.acquire), load.stale_rebases.load(.acquire), backups, drain_ms, s.p50, s.p95, s.p99, s.max, std.zig.fmtString(window_text.written()), std.zig.fmtString(sample_text.written()) });

    const sequence = (try service.db.status()).sequence;
    service.stop();
    stopped = true;
    var reopened = try Database.open(gpa, io, tmp.dir, "l06", serve_options);
    defer reopened.close();
    try std.testing.expectEqual(sequence, (try reopened.status()).sequence);
}

test "L04 saturation probe 16 unpaced head-free producers against 16 workers stays exact" {
    // Offered far beyond capacity (no pacing). Head-free intake removes the
    // stale-head retry storm; the only refusals are proven HTTP 503 busy.
    // Every batch must still be acknowledged exactly once with no lost or
    // duplicated effect.
    var runtime: std.Io.Threaded = .init(gpa, .{ .concurrent_limit = .limited(128) });
    defer runtime.deinit();
    const io = runtime.io();
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var service: Service = undefined;
    try service.open(io, tmp.dir, "saturation");
    defer service.stop();
    const client = try service.client();
    try service.configure(client);

    const batches = 600;
    const due = try a.alloc(u64, batches);
    @memset(due, 0);
    const producers = 16;
    var load: Load = .{ .io = io, .app = &service.app, .client = client, .start = undefined, .due_ms = due, .pool = 20_000, .time_step_ms = 0, .service_ns = try a.alloc(u64, batches), .offered_ns = try a.alloc(u64, batches) };
    load.start = Timestamp.now(io, .awake);
    try runWorkers(&load, producers);
    const finished_ms = elapsedMs(io, load.start);

    const offered_events: u64 = batches * batch_events;
    try std.testing.expectEqual(@as(u64, batches), load.acked_batches.load(.acquire));
    try std.testing.expectEqual(@as(u64, 20_000), load.accepted.load(.acquire));
    try std.testing.expectEqual(offered_events - 20_000, load.duplicates.load(.acquire));
    try expectText("20000", try load.analytics(a, 7, 0, 2_000));
    const refusals = load.stale_rebases.load(.acquire) + load.busy.load(.acquire) + load.http_rejections.load(.acquire) + load.transport_errors.load(.acquire) + load.deadline.load(.acquire);
    const s = distribution(try a.dupe(u64, load.service_ns));
    try std.testing.expectEqual(@as(u64, 0), load.stale_rebases.load(.acquire));
    try std.testing.expectEqual(@as(u64, 0), load.http_rejections.load(.acquire) + load.transport_errors.load(.acquire));
    std.debug.print("L04 saturation evidence: producers={d} server_workers=16 batches={d} offered_events={d} accepted={d} duplicates={d} achieved_events_per_s={d} finished_ms={d} stale_rebases={d} busy={d} http_rejections={d} transport_errors={d} deadline={d} refusals={d} replayed_acks={d} max_queue_depth={d} command_requests={d} command_bytes={d} service_ns p50={d} p95={d} p99={d} max={d} maxrss={d}\n", .{ producers, batches, offered_events, load.accepted.load(.acquire), load.duplicates.load(.acquire), offered_events * 1000 / @max(finished_ms, 1), finished_ms, load.stale_rebases.load(.acquire), load.busy.load(.acquire), load.http_rejections.load(.acquire), load.transport_errors.load(.acquire), load.deadline.load(.acquire), refusals, load.replayed_acks.load(.acquire), load.max_pending_jobs.load(.acquire), load.command_requests.load(.acquire), load.command_bytes.load(.acquire), s.p50, s.p95, s.p99, s.max, maxRss() });
    // ACCEPTANCE target: service+client resident memory <= 1 GiB (in-process peak here).
    try std.testing.expect(maxRss() <= 1 << 30);
}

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
