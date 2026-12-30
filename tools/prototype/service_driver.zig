//! P26 separate-process service driver. Spawns `rural serve` as its own
//! process on a fresh store per load phase and drives it over loopback HTTP
//! with head-free 64-event `ingest_events` producers on persistent
//! connections, one batch in flight each. Phases: capacity calibration
//! (closed loop, P in {1,2,4,8,12}, three repeats), calibrated overload at
//! max(4 x baseline, 4 x C) with resume, drain and restart, a 40 s novel-event
//! baseline, 100 fork/edit/drop cycles with a pinned reader (three repeats
//! each), and a baseline soak that samples the child by PID every 5 s.
//! `native` stays unmeasured unless `--native-visual` attaches the GUI client
//! during baseline and telemetry is folded in afterward. Writes the
//! rural-p26-mixed-load/v2 artifact checked by scripts/check_mixed_load.py.
const std = @import("std");
const builtin = @import("builtin");
const rural = @import("rural");
const Connection = rural.client_connection.Connection;
const Session = rural.client_connection.Session;
const Timestamp = std.Io.Clock.Timestamp;
const Value = std.json.Value;
const gpa = std.heap.smp_allocator;

const batch_events = 64;
const pool = 20_000;
const baseline_events_per_s = 500;
const baseline_interval_ns = 128 * std.time.ns_per_ms; // 500 ev/s in 64-event batches
const producer_counts = [_]usize{ 1, 2, 4, 8, 12 };
const overload_producers = 16;
const soak_producers = 2;
const outbox_batches = 64;
const step_batch_cap = 60_000; // below the 100,000-receipt and -record lifetime caps
const idle_reopen_ms = 800; // the listener closes idle connections after 1 s
const record_cap = 100_000; // fresh-store per-branch record and receipt caps (serve defaults)
const baseline_seconds: u64 = 40;
const baseline_batches: usize = 313; // 312 full batches plus a 32-event tail = 20_000 events
const candidate_target: u64 = 1000;
const viewport_limit: u64 = 50;
const branch_cycles: usize = 100;
const branch_cap: u64 = 1024;
const retained_bound_bytes: u64 = 8 * 1024 * 1024;
const cap_budget = 0.75;

/// 30 s, or the longest whole-second window whose accepted work at C keeps a
/// fresh store's per-batch result records within 75% of the record cap left
/// after the 20,000 event records (receipts are looser by the same count).
fn overloadWindowS(capacity: f64) u64 {
    const batches_per_s = @max(capacity, 1) / batch_events;
    const safe = cap_budget * @as(f64, record_cap - pool) / batches_per_s;
    return std.math.clamp(@as(u64, @intFromFloat(safe)), 10, 30);
}

const ProcessSample = struct { rss_bytes: u64, threads: u64, open_files: u64 };

fn processSampleMac(pid: c_int) !ProcessSample {
    if (comptime builtin.os.tag != .macos) return error.ProcessInfo else {
        const mac = struct {
            extern "c" fn proc_pidinfo(pid: c_int, flavor: c_int, arg: u64, buffer: ?*anyopaque, size: c_int) c_int;
            const TaskInfo = extern struct {
                virtual_size: u64,
                resident_size: u64,
                total_user: u64,
                total_system: u64,
                threads_user: u64,
                threads_system: u64,
                policy: i32,
                faults: i32,
                pageins: i32,
                cow_faults: i32,
                messages_sent: i32,
                messages_received: i32,
                syscalls_mach: i32,
                syscalls_unix: i32,
                csw: i32,
                threadnum: i32,
                numrunning: i32,
                priority: i32,
            };
        };
        var info: mac.TaskInfo = undefined;
        if (mac.proc_pidinfo(pid, 4, 0, &info, @sizeOf(mac.TaskInfo)) != @sizeOf(mac.TaskInfo)) return error.ProcessInfo;
        var fds: [4096]u64 = undefined;
        const fd_bytes = mac.proc_pidinfo(pid, 1, 0, &fds, @sizeOf(@TypeOf(fds)));
        if (fd_bytes < 0) return error.ProcessInfo;
        return .{ .rss_bytes = info.resident_size, .threads = @intCast(info.threadnum), .open_files = @as(u64, @intCast(fd_bytes)) / 8 };
    }
}

fn leadingNumber(line: []const u8) ?u64 {
    var digits: []const u8 = line;
    while (digits.len > 0 and (digits[0] < '0' or digits[0] > '9')) digits = digits[1..];
    if (digits.len == 0) return null;
    var end: usize = 0;
    while (end < digits.len and digits[end] >= '0' and digits[end] <= '9') end += 1;
    return std.fmt.parseInt(u64, digits[0..end], 10) catch null;
}

fn processSampleLinux(service: *Service) !ProcessSample {
    var status_path: [64]u8 = undefined;
    const status_name = std.fmt.bufPrint(&status_path, "/proc/{d}/status", .{service.pid()}) catch return error.ProcessInfo;
    // /proc files report size 0, so a size-based read would see an empty image.
    var status_file = try std.Io.Dir.cwd().openFile(service.io, status_name, .{});
    defer status_file.close(service.io);
    var status_buf: [8192]u8 = undefined;
    const status_len = try status_file.readPositionalAll(service.io, &status_buf, 0);
    const status = status_buf[0..status_len];
    var rss_kb: ?u64 = null;
    var threads: ?u64 = null;
    var lines = std.mem.splitScalar(u8, status, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "VmRSS:")) rss_kb = leadingNumber(line);
        if (std.mem.startsWith(u8, line, "Threads:")) threads = leadingNumber(line);
    }
    var fd_path: [64]u8 = undefined;
    const fd_name = std.fmt.bufPrint(&fd_path, "/proc/{d}/fd", .{service.pid()}) catch return error.ProcessInfo;
    var fd_dir = try std.Io.Dir.openDirAbsolute(service.io, fd_name, .{ .iterate = true });
    defer fd_dir.close(service.io);
    var files: u64 = 0;
    var iterator = fd_dir.iterate();
    while (try iterator.next(service.io)) |_| files += 1;
    return .{
        .rss_bytes = (rss_kb orelse return error.ProcessInfo) * 1024,
        .threads = threads orelse return error.ProcessInfo,
        .open_files = files,
    };
}

fn processSample(service: *Service) !ProcessSample {
    if (builtin.os.tag == .macos) return processSampleMac(service.pid());
    if (builtin.os.tag == .linux) return processSampleLinux(service);
    return error.ProcessInfo;
}

fn nowNs(io: std.Io, start: Timestamp) u64 {
    return @intCast(@max(start.durationTo(Timestamp.now(io, .awake)).raw.nanoseconds, 0));
}

fn sleepNs(io: std.Io, ns: u64) !void {
    if (ns > 0) try std.Io.sleep(io, .fromNanoseconds(@intCast(ns)), .awake);
}

fn jitterMs(io: std.Io, hint: u64) u64 {
    var noise: [1]u8 = undefined;
    io.random(&noise);
    return @max(1, @min(1000, hint / 2 + hint * noise[0] / 255));
}

fn field(object: std.json.ObjectMap, name: []const u8) ![]const u8 {
    const value = object.get(name) orelse return error.MissingField;
    return if (value == .string) value.string else error.InvalidField;
}

fn number(object: std.json.ObjectMap, name: []const u8) !u64 {
    return std.fmt.parseInt(u64, try field(object, name), 10);
}

const Rejection = struct {
    operation: []const u8,
    reply: []const u8,

    pub fn format(self: Rejection, writer: *std.Io.Writer) !void {
        try writer.print("driver \"{f}\" rejected: \"{f}\"", .{ std.zig.fmtString(self.operation), std.zig.fmtString(self.reply) });
    }
};

fn logRejection(operation: []const u8, reply: []const u8) void {
    std.debug.print("{f}\n", .{Rejection{ .operation = operation, .reply = reply }});
}

/// Capture durable identity at creation. Only the session is bound at send time.
const Request = struct {
    store_id: [16]u8,
    receipt_epoch: ?u64,
    id: [16]u8,
    branch: u64,
    head: ?u64,
    operation: []const u8,
    arguments: []const u8,

    fn route(self: Request) rural.client_connection.Route {
        return if (self.receipt_epoch != null) .command else .query;
    }

    fn envelope(self: Request, a: std.mem.Allocator, session: *const rural.client_session.Session) ![]u8 {
        if (!std.mem.eql(u8, &self.store_id, &session.descriptor.store_id)) return error.StoreMismatch;
        var epoch_buf: [48]u8 = undefined;
        const epoch = if (self.receipt_epoch) |n| try std.fmt.bufPrint(&epoch_buf, ",\"receipt_epoch\":\"{d}\"", .{n}) else "";
        var head_buf: [48]u8 = undefined;
        const head = if (self.head) |n| try std.fmt.bufPrint(&head_buf, ",\"expected_head\":\"{d}\"", .{n}) else "";
        return std.fmt.allocPrint(a,
            \\{{"protocol":"{s}","store_id":"{s}","session_id":"{s}","request_id":"{s}","branch_id":"{d}"{s}{s},"operation":{f},"arguments":{s}}}
        , .{ rural.client.protocol, std.fmt.bytesToHex(self.store_id, .lower), std.fmt.bytesToHex(session.descriptor.session_id, .lower), std.fmt.bytesToHex(self.id, .lower), self.branch, epoch, head, std.json.fmt(self.operation, .{}), self.arguments });
    }
};

/// One `rural serve` child process and its owner connection.
const Service = struct {
    io: std.Io,
    child: std.process.Child,
    work: []const u8,
    name: []const u8,
    store_path: []const u8,
    identity: rural.client_session.Session,
    conn: Connection,
    receipt_epoch: u64,

    fn start(self: *Service, io: std.Io, a: std.mem.Allocator, binary: []const u8, work: []const u8, name: []const u8) !void {
        self.io = io;
        self.work = work;
        self.name = name;
        self.store_path = try std.fs.path.join(a, &.{ work, name });
        std.Io.Dir.cwd().deleteFile(io, try std.fs.path.join(a, &.{ self.store_path, "runtime.json" })) catch {};
        self.child = try std.process.spawn(io, .{ .argv = &.{ binary, "serve", work, name }, .stdout = .ignore, .stderr = .inherit });
        errdefer self.child.kill(io);
        const deadline = Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(30) });
        while (true) {
            if (Timestamp.compare(.now(io, .awake), .gte, deadline)) return error.ServiceStartTimeout;
            if (self.ready(a)) |_| return else |_| try std.Io.sleep(io, .fromMilliseconds(20), .awake);
        }
    }

    fn ready(self: *Service, a: std.mem.Allocator) !void {
        self.identity = try rural.client_session.Session.load(gpa, self.io, self.store_path);
        self.conn = .{ .descriptor = self.identity.descriptor, .expected_store = self.identity.descriptor.store_id, .expected_session = self.identity.descriptor.session_id, .bearer_token = &self.identity.token };
        var response = try self.identity.sendBounded(a, self.io, .status, "{}", 10_000, 8192);
        defer response.deinit();
        try self.captureStatus(&response);
    }

    fn captureStatus(self: *Service, response: *const rural.client.Response) !void {
        const epoch = try self.identity.receiptEpochFromStatus(response);
        const result = response.parsed.value.object.get("result").?.object;
        const session_hex = std.fmt.bytesToHex(self.identity.descriptor.session_id, .lower);
        if (!std.mem.eql(u8, try field(result, "session_id"), &session_hex)) return error.StaleDescriptor;
        self.receipt_epoch = epoch;
    }

    fn pid(self: *const Service) c_int {
        return @intCast(self.child.id.?);
    }

    fn stop(self: *Service) !void {
        try std.posix.kill(self.child.id.?, .TERM);
        _ = try self.child.wait(self.io);
    }

    fn status(self: *Service, a: std.mem.Allocator) !std.json.ObjectMap {
        const reply = try self.conn.send(a, self.io, .status, "{}", 10_000);
        const parsed = try std.json.parseFromSliceLeaky(Value, a, reply, .{});
        if (!parsed.object.get("ok").?.bool) return error.StatusRejected;
        return parsed.object.get("result").?.object;
    }

    fn controlHead(self: *Service, a: std.mem.Allocator) !u64 {
        const reply = try self.conn.send(a, self.io, .status, "{}", 10_000);
        const parsed = try std.json.parseFromSliceLeaky(Value, a, reply, .{});
        return number(parsed.object, "delivery_authority_epoch");
    }

    fn commandRequest(self: *const Service, id: [16]u8, branch: u64, head: ?u64, operation: []const u8, arguments: []const u8) Request {
        return .{ .store_id = self.identity.descriptor.store_id, .receipt_epoch = self.receipt_epoch, .id = id, .branch = branch, .head = head, .operation = operation, .arguments = arguments };
    }

    fn queryRequest(self: *const Service, id: [16]u8, branch: u64, operation: []const u8, arguments: []const u8) Request {
        return .{ .store_id = self.identity.descriptor.store_id, .receipt_epoch = null, .id = id, .branch = branch, .head = null, .operation = operation, .arguments = arguments };
    }

    fn send(self: *Service, a: std.mem.Allocator, request: Request, timeout_ms: u32) ![]u8 {
        return self.conn.send(a, self.io, request.route(), try request.envelope(a, &self.identity), timeout_ms);
    }

    /// Busy retries the same intent. A head conflict requires a new one.
    fn command(self: *Service, a: std.mem.Allocator, seed: u64, branch: u64, operation: []const u8, arguments: []const u8) !u64 {
        var retries: u64 = 0;
        while (retries < 50) {
            var id: [16]u8 = undefined;
            std.mem.writeInt(u64, id[0..8], seed, .little);
            std.mem.writeInt(u64, id[8..16], retries, .little);
            const head = if (branch == 2) try self.controlHead(a) else if (branch == 1) try number(try self.status(a), "main_head") else try self.branchHead(a, branch);
            const request = self.commandRequest(id, branch, head, operation, arguments);
            while (retries < 50) {
                const reply = try self.send(a, request, 30_000);
                const parsed = try std.json.parseFromSliceLeaky(Value, a, reply, .{});
                if (parsed.object.get("ok").?.bool) return retries;
                const code = try field(parsed.object.get("error").?.object, "code");
                retries += 1;
                if (std.mem.eql(u8, code, "busy")) continue;
                if (std.mem.eql(u8, code, "conflict") or std.mem.eql(u8, code, "stale_head")) break;
                logRejection(operation, reply);
                return error.CommandRejected;
            }
        }
        return error.ConflictStarved;
    }

    fn configure(self: *Service, a: std.mem.Allocator, with_schema: bool) !void {
        _ = try self.command(a, 1, 2, "register_source", "{\"source_id\":\"one\",\"island_id\":\"island\"}");
        _ = try self.command(a, 2, 2, "define_metric", "{\"id\":\"count\",\"version\":\"1\",\"source_metric\":\"hits\",\"aggregation\":\"count\"}");
        if (with_schema) _ = try self.command(a, 3, 1, "define_schema", "{\"collection\":\"notes\",\"schema\":{\"id\":\"note\",\"version\":\"1\",\"fields\":[{\"name\":\"title\",\"primitive\":\"string\",\"required\":true}]}}");
    }

    fn analytics(self: *Service, a: std.mem.Allocator, seed: u64, start_ms: i64, end_ms: i64) !u64 {
        return self.analyticsLease(a, seed, start_ms, end_ms, null);
    }

    fn analyticsLease(self: *Service, a: std.mem.Allocator, seed: u64, start_ms: i64, end_ms: i64, lease_id: ?[]const u8) !u64 {
        var id: [16]u8 = .{0x3c} ** 16;
        std.mem.writeInt(u64, id[0..8], seed, .little);
        const lease = if (lease_id) |token| try std.fmt.allocPrint(a, ",\"lease_id\":{f}", .{std.json.fmt(token, .{})}) else "";
        const args = try std.fmt.allocPrint(a, "{{\"metric_id\":\"count\",\"metric_version\":\"1\",\"island_id\":\"island\",\"required_sources\":[\"one\"],\"as_of_ms\":\"{d}\",\"start_ms\":\"{d}\",\"end_ms\":\"{d}\"{s}}}", .{ end_ms, start_ms, end_ms, lease });
        const reply = try self.send(a, self.queryRequest(id, 1, "analytics", args), 10_000);
        const parsed = try std.json.parseFromSliceLeaky(Value, a, reply, .{});
        if (!parsed.object.get("ok").?.bool) {
            logRejection("analytics", reply);
            return error.AnalyticsRejected;
        }
        return number(parsed.object.get("result").?.object, "value");
    }

    fn pinSnapshot(self: *Service, a: std.mem.Allocator, seed: u64) ![]const u8 {
        var id: [16]u8 = .{0xb1} ** 16;
        std.mem.writeInt(u64, id[0..8], seed, .little);
        const reply = try self.send(a, self.queryRequest(id, 1, "pin_snapshot", "{}"), 10_000);
        const parsed = try std.json.parseFromSliceLeaky(Value, a, reply, .{});
        // Sprint 36: tip requires pin_snapshot; silent window-only fallback is not L05 provenance.
        if (!parsed.object.get("ok").?.bool) {
            logRejection("pin_snapshot", reply);
            return error.PinSnapshotRejected;
        }
        return try a.dupe(u8, parsed.object.get("result").?.object.get("lease_id").?.string);
    }

    fn releaseSnapshot(self: *Service, a: std.mem.Allocator, seed: u64, lease_id: []const u8) !void {
        var id: [16]u8 = .{0xb2} ** 16;
        std.mem.writeInt(u64, id[0..8], seed, .little);
        const args = try std.fmt.allocPrint(a, "{{\"lease_id\":{f}}}", .{std.json.fmt(lease_id, .{})});
        const reply = try self.send(a, self.queryRequest(id, 1, "release", args), 10_000);
        const parsed = try std.json.parseFromSliceLeaky(Value, a, reply, .{});
        if (!parsed.object.get("ok").?.bool) {
            logRejection("release", reply);
            return error.ReleaseSnapshotRejected;
        }
    }

    fn journalBytes(self: *Service, a: std.mem.Allocator) !u64 {
        return (try std.Io.Dir.cwd().statFile(self.io, try std.fs.path.join(a, &.{ self.store_path, "journal.log" }), .{})).size;
    }

    /// Exact identity set: each of 20 event-time windows holds 1,000 distinct
    /// identities, and the whole range holds 20,000.
    fn identityWindows(self: *Service, a: std.mem.Allocator, seed: u64) !struct { total: u64, windows_exact: u64 } {
        var exact: u64 = 0;
        for (0..20) |k| {
            const from: i64 = 1000 + @as(i64, @intCast(k)) * 1000;
            if (try self.analytics(a, seed + k, from, from + 1000) == 1000) exact += 1;
        }
        return .{ .total = try self.analytics(a, seed + 100, 0, 1000 + pool), .windows_exact = exact };
    }

    fn branchHead(self: *Service, a: std.mem.Allocator, branch: u64) !u64 {
        var id: [16]u8 = .{0x21} ** 16;
        std.mem.writeInt(u64, id[0..8], branch, .little);
        const reply = try self.send(a, self.queryRequest(id, 1, "branches", "{}"), 10_000);
        const parsed = try std.json.parseFromSliceLeaky(Value, a, reply, .{});
        if (!parsed.object.get("ok").?.bool) return error.BranchesRejected;
        for (parsed.object.get("result").?.object.get("branches").?.array.items) |row| {
            if (try number(row.object, "id") == branch) return number(row.object, "head");
        }
        return error.UnknownBranch;
    }

    fn queryOk(self: *Service, a: std.mem.Allocator, seed: u64, branch: u64, operation: []const u8, arguments: []const u8) !std.json.Value {
        var id: [16]u8 = .{0x31} ** 16;
        std.mem.writeInt(u64, id[0..8], seed, .little);
        const reply = try self.send(a, self.queryRequest(id, branch, operation, arguments), 10_000);
        const parsed = try std.json.parseFromSliceLeaky(Value, a, reply, .{});
        if (!parsed.object.get("ok").?.bool) {
            logRejection(operation, reply);
            return error.QueryRejected;
        }
        return parsed;
    }
};

const Sample = struct { t_ms: u64, rss_bytes: u64, threads: u64, open_files: u64, queue_depth: u64, active_connections: u64, journal_bytes: u64, receipts: u64, main_records: u64, refused_total: u64, shed_total: u64 };

fn sample(service: *Service, a: std.mem.Allocator, t_ms: u64) !Sample {
    const info = try processSample(service);
    const result = try service.status(a);
    const admission = result.get("admission").?.object;
    const resources = result.get("resources").?.object;
    return .{
        .t_ms = t_ms,
        .rss_bytes = info.rss_bytes,
        .threads = info.threads,
        .open_files = info.open_files,
        .queue_depth = try number(admission, "queue_depth") + try number(admission, "active_jobs"),
        .active_connections = try number(resources, "active_connections"),
        .journal_bytes = try service.journalBytes(a),
        .receipts = try number(resources, "receipts"),
        .main_records = try number(resources, "main_records"),
        .refused_total = try number(admission, "refused"),
        .shed_total = try number(admission, "shed"),
    };
}

const Ack = struct { created_ns: u64, acked_ns: u64, admitted_ns: u64, attempts: u32 };

const Load = struct {
    io: std.Io,
    service: *Service,
    start: Timestamp,
    time_step_ms: i64,
    stop_ns: std.atomic.Value(u64) = .init(std.math.maxInt(u64)),
    cursor: std.atomic.Value(u64) = .init(0),
    batch_seq: std.atomic.Value(u64) = .init(0),
    offered_new: std.atomic.Value(u64) = .init(0),
    source_deferred: std.atomic.Value(u64) = .init(0),
    attempts: std.atomic.Value(u64) = .init(0),
    refused: std.atomic.Value(u64) = .init(0),
    transport_errors: std.atomic.Value(u64) = .init(0),
    reconnects: std.atomic.Value(u64) = .init(0),
    unexpected: std.atomic.Value(u64) = .init(0),
    accepted: std.atomic.Value(u64) = .init(0),
    duplicates: std.atomic.Value(u64) = .init(0),
    request_bytes: std.atomic.Value(u64) = .init(0),
    mutex: std.Io.Mutex = .init,
    acks: std.array_list.Managed(Ack),
    retry_hints: std.array_list.Managed(u64),
    // Open loop: every producer owns slots index, index + N, ...
    due_ns: []const u64 = &.{},
    producers: usize = 1,
    /// When non-zero, stop after this many events. The final batch may be short.
    event_limit: u64 = 0,
    offered_events: std.atomic.Value(u64) = .init(0),

    fn nextBatch(self: *Load, a: std.mem.Allocator) !Batch {
        const room: u64 = if (self.event_limit == 0) batch_events else self.event_limit -| self.cursor.load(.monotonic);
        const n: usize = @intCast(@min(@as(u64, batch_events), room));
        if (n == 0) return error.EmptyBatch;
        const first = self.cursor.fetchAdd(n, .monotonic);
        _ = self.offered_events.fetchAdd(n, .monotonic);
        var out: std.Io.Writer.Allocating = .init(a);
        try out.writer.writeAll("{\"source_id\":\"one\",\"events\":[");
        for (0..n) |j| {
            const identity = (first + j) % pool;
            if (j != 0) try out.writer.writeAll(",");
            try out.writer.print("{{\"event_id\":\"evt-{d:0>6}\",\"metric_id\":\"count\",\"metric_version\":\"1\",\"units\":\"1\",\"event_time_ms\":\"{d}\",\"kind\":\"raw\"}}", .{ identity, 1000 + @as(i64, @intCast(identity)) * self.time_step_ms });
        }
        try out.writer.writeAll("]}");
        var id: [16]u8 = .{0x5a} ** 16;
        std.mem.writeInt(u64, id[0..8], self.batch_seq.fetchAdd(1, .monotonic), .little);
        return .{ .request = self.service.commandRequest(id, 1, null, "ingest_events", out.written()), .created_ns = nowNs(self.io, self.start) };
    }

    fn record(self: *Load, ack: Ack, hint: ?u64) !void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (hint) |h| try self.retry_hints.append(h) else try self.acks.append(ack);
    }
};

const Batch = struct { request: Request, created_ns: u64, attempts: u32 = 0, first_ns: u64 = 0 };

const Producer = struct {
    load: *Load,
    index: usize,
    session: ?Session = null,
    last_ns: u64 = 0,

    fn close(self: *Producer) void {
        if (self.session) |*s| s.close();
        self.session = null;
    }

    fn exchange(self: *Producer, a: std.mem.Allocator, body: []const u8) ![]u8 {
        const io = self.load.io;
        const now = nowNs(io, self.load.start);
        if (self.session != null and (self.session.?.closed or now -| self.last_ns > idle_reopen_ms * std.time.ns_per_ms)) self.close();
        const reused = self.session != null;
        if (self.session == null) self.session = try Session.openTimed(gpa, io, self.load.service.conn, 10_000);
        defer self.last_ns = nowNs(io, self.load.start);
        return self.session.?.send(a, .command, body, 10_000) catch |err| {
            self.session = null;
            if (!reused or err == error.DeadlineExceeded) return err;
            _ = self.load.reconnects.fetchAdd(1, .monotonic);
            self.session = try Session.openTimed(gpa, io, self.load.service.conn, 10_000);
            return self.session.?.send(a, .command, body, 10_000) catch |retry| {
                self.session = null;
                return retry;
            };
        };
    }

    /// One attempt. Returns true when acknowledged; a proven busy refusal
    /// returns false after its jittered server hint, keeping the identity.
    fn attempt(self: *Producer, a: std.mem.Allocator, batch: *Batch) !bool {
        const load = self.load;
        const began = nowNs(load.io, load.start);
        if (batch.attempts == 0) batch.first_ns = began;
        batch.attempts += 1;
        _ = load.attempts.fetchAdd(1, .monotonic);
        const body = try batch.request.envelope(a, &load.service.identity);
        _ = load.request_bytes.fetchAdd(body.len, .monotonic);
        const reply = self.exchange(a, body) catch {
            _ = load.transport_errors.fetchAdd(1, .monotonic);
            try std.Io.sleep(load.io, .fromMilliseconds(2), .awake);
            return false;
        };
        const parsed = try std.json.parseFromSliceLeaky(Value, a, reply, .{});
        if (parsed.object.get("ok").?.bool) {
            const result = parsed.object.get("result").?.object;
            _ = load.accepted.fetchAdd(try number(result, "accepted"), .monotonic);
            _ = load.duplicates.fetchAdd(try number(result, "duplicates"), .monotonic);
            const acked = nowNs(load.io, load.start);
            try load.record(.{ .created_ns = batch.created_ns, .acked_ns = acked, .admitted_ns = acked - began, .attempts = batch.attempts }, null);
            return true;
        }
        const failure = parsed.object.get("error").?.object;
        const code = try field(failure, "code");
        if (std.mem.eql(u8, code, "busy") and failure.get("rejection_proven").?.bool) {
            _ = load.refused.fetchAdd(1, .monotonic);
            const hint = try number(failure, "retry_after_ms");
            try load.record(undefined, hint);
            try std.Io.sleep(load.io, .fromMilliseconds(@intCast(jitterMs(load.io, hint))), .awake);
            return false;
        }
        _ = load.unexpected.fetchAdd(1, .monotonic);
        logRejection("ingest_events", reply);
        return error.UnexpectedRejection;
    }

    /// Closed loop: one new batch at a time until the stop time.
    fn closedLoop(self: *Producer) anyerror!void {
        defer self.close();
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        const load = self.load;
        while (nowNs(load.io, load.start) < load.stop_ns.load(.acquire)) {
            const a = arena.allocator();
            var batch = try load.nextBatch(a);
            _ = load.offered_new.fetchAdd(1, .monotonic);
            while (!try self.attempt(a, &batch)) {}
            _ = arena.reset(.retain_capacity);
        }
    }

    /// Open loop over this producer's scheduled slots with a bounded outbox.
    /// A slot that finds the outbox full is source-deferred: the event stream
    /// is delayed, never gapped, because identities are drawn on enqueue.
    fn openLoop(self: *Producer) anyerror!void {
        defer self.close();
        const load = self.load;
        var outbox_arena = std.heap.ArenaAllocator.init(gpa);
        defer outbox_arena.deinit();
        var scratch = std.heap.ArenaAllocator.init(gpa);
        defer scratch.deinit();
        var outbox: [outbox_batches]Batch = undefined;
        var head: usize = 0;
        var count: usize = 0;
        var slot = self.index;
        while (true) {
            const now = nowNs(load.io, load.start);
            while (slot < load.due_ns.len and load.due_ns[slot] <= now) : (slot += load.producers) {
                if (count == outbox_batches) {
                    _ = load.source_deferred.fetchAdd(1, .monotonic);
                    continue;
                }
                outbox[(head + count) % outbox_batches] = try load.nextBatch(outbox_arena.allocator());
                count += 1;
                _ = load.offered_new.fetchAdd(1, .monotonic);
            }
            if (count == 0) {
                if (slot >= load.due_ns.len) return;
                try sleepNs(load.io, load.due_ns[slot] -| nowNs(load.io, load.start));
                if (self.session != null and nowNs(load.io, load.start) -| self.last_ns > idle_reopen_ms * std.time.ns_per_ms) self.close();
                continue;
            }
            if (try self.attempt(scratch.allocator(), &outbox[head])) {
                head = (head + 1) % outbox_batches;
                count -= 1;
                if (count == 0) _ = outbox_arena.reset(.retain_capacity);
            }
            _ = scratch.reset(.retain_capacity);
        }
    }
};

fn runProducers(load: *Load, count: usize, open: bool) anyerror!void {
    var producers: [overload_producers]Producer = undefined;
    var futures: [overload_producers]std.Io.Future(anyerror!void) = undefined;
    load.producers = count;
    for (producers[0..count], futures[0..count], 0..) |*p, *f, i| {
        p.* = .{ .load = load, .index = i };
        f.* = if (open) try load.io.concurrent(Producer.openLoop, .{p}) else try load.io.concurrent(Producer.closedLoop, .{p});
    }
    var first: ?anyerror = null;
    for (futures[0..count]) |*f| f.await(load.io) catch |err| {
        if (first == null) first = err;
    };
    if (first) |err| return err;
}

const Distribution = struct { samples: usize, p50_ms: f64, p95_ms: f64, p99_ms: f64, max_ms: f64 };
fn distribution(a: std.mem.Allocator, values: []const u64) !Distribution {
    if (values.len == 0) return .{ .samples = 0, .p50_ms = 0, .p95_ms = 0, .p99_ms = 0, .max_ms = 0 };
    const sorted = try a.dupe(u64, values);
    std.mem.sort(u64, sorted, {}, std.sort.asc(u64));
    const pick = struct {
        fn at(s: []const u64, per_mille: usize) f64 {
            const rank = (s.len * per_mille + 999) / 1000;
            return @as(f64, @floatFromInt(s[@max(rank, 1) - 1])) / std.time.ns_per_ms;
        }
    }.at;
    return .{ .samples = sorted.len, .p50_ms = pick(sorted, 500), .p95_ms = pick(sorted, 950), .p99_ms = pick(sorted, 990), .max_ms = @as(f64, @floatFromInt(sorted[sorted.len - 1])) / std.time.ns_per_ms };
}

fn newLoad(io: std.Io, service: *Service, time_step_ms: i64) Load {
    return .{ .io = io, .service = service, .start = Timestamp.now(io, .awake), .time_step_ms = time_step_ms, .acks = .init(gpa), .retry_hints = .init(gpa) };
}

const Step = struct { producers: usize, events_per_s: f64, batches: usize, measured_s: f64, admitted_ack: Distribution, refused: u64, meets_slo: bool };
const CalibrationRun = struct { steps: []const Step, capacity_events_per_s: f64 };
const Calibration = struct { runs: []const CalibrationRun, capacity_events_per_s: f64, cv: f64, slo_p95_ms: f64, warmup_s: u64, measure_s: u64 };

fn calibrate(io: std.Io, a: std.mem.Allocator, binary: []const u8, work: []const u8, warmup_s: u64, measure_s: u64) !Calibration {
    var runs: [3]CalibrationRun = undefined;
    var capacities: [3]f64 = undefined;
    for (&runs, &capacities, 0..) |*run, *capacity, r| {
        var steps: [producer_counts.len]Step = undefined;
        capacity.* = 0;
        for (producer_counts, &steps) |p, *step| {
            var service: Service = undefined;
            try service.start(io, a, binary, work, try std.fmt.allocPrint(a, "cal-{d}-p{d}", .{ r + 1, p }));
            defer service.stop() catch {};
            try service.configure(a, false);
            var load = newLoad(io, &service, 0);
            load.stop_ns.store((warmup_s + measure_s) * std.time.ns_per_s, .release);
            // Stop early before a lifetime cap; the window shrinks accordingly.
            var guard = try io.concurrent(capGuard, .{&load});
            try runProducers(&load, p, false);
            guard.cancel(io) catch {};
            const stop = @min(load.stop_ns.load(.acquire), nowNs(io, load.start));
            const lo = warmup_s * std.time.ns_per_s;
            var latencies = std.array_list.Managed(u64).init(a);
            for (load.acks.items) |ack| if (ack.acked_ns >= lo and ack.acked_ns <= stop) try latencies.append(ack.acked_ns - ack.created_ns);
            const measured_s = @as(f64, @floatFromInt(stop -| lo)) / std.time.ns_per_s;
            const dist = try distribution(a, latencies.items);
            const rate = @as(f64, @floatFromInt(latencies.items.len * batch_events)) / @max(measured_s, 0.001);
            const refused = load.refused.load(.acquire);
            step.* = .{ .producers = p, .events_per_s = rate, .batches = latencies.items.len, .measured_s = measured_s, .admitted_ack = dist, .refused = refused, .meets_slo = dist.p95_ms <= 50 and refused == 0 };
            if (step.meets_slo) capacity.* = @max(capacity.*, rate);
            std.debug.print("calibration run={d} P={d} events_per_s={d:.0} p95_ms={d:.2} refused={d}\n", .{ r + 1, p, rate, dist.p95_ms, refused });
        }
        run.* = .{ .steps = try a.dupe(Step, &steps), .capacity_events_per_s = capacity.* };
    }
    var sorted = capacities;
    std.mem.sort(f64, &sorted, {}, std.sort.asc(f64));
    var mean: f64 = 0;
    for (capacities) |c| mean += c / 3;
    var variance: f64 = 0;
    for (capacities) |c| variance += (c - mean) * (c - mean) / 3;
    return .{ .runs = try a.dupe(CalibrationRun, &runs), .capacity_events_per_s = sorted[1], .cv = if (mean > 0) @sqrt(variance) / mean else 0, .slo_p95_ms = 50, .warmup_s = warmup_s, .measure_s = measure_s };
}

fn capGuard(load: *Load) anyerror!void {
    while (true) {
        try std.Io.sleep(load.io, .fromMilliseconds(50), .awake);
        if (load.batch_seq.load(.acquire) >= step_batch_cap) {
            load.stop_ns.store(nowNs(load.io, load.start), .release);
            return;
        }
    }
}

fn schedule(a: std.mem.Allocator, segments: []const [2]u64) ![]u64 {
    // segments: [duration_ns, interval_ns]
    var due = std.array_list.Managed(u64).init(a);
    var offset: u64 = 0;
    for (segments) |segment| {
        var t: u64 = 0;
        while (t < segment[0]) : (t += segment[1]) try due.append(offset + t);
        offset += segment[0];
    }
    return due.items;
}

const Overload = struct {
    capacity_events_per_s: f64,
    offered_events_per_s: f64,
    window_s: u64,
    producers: usize,
    outbox_batches: usize,
    scheduled_new_batches: usize,
    offered_new_batches: u64,
    source_deferred_batches: u64,
    attempted_requests: u64,
    acknowledged_batches: usize,
    accepted_events: u64,
    duplicate_events: u64,
    refused_503: u64,
    transport_errors: u64,
    reconnects: u64,
    goodput_events_per_s: f64,
    goodput_timeline_events_per_s: []const u64,
    admitted_ack: Distribution,
    end_to_end: Distribution,
    retry_after_ms: Distribution,
    max_attempts: u64,
    queue_wait_p99_us: u64,
    queue_wait_max_us: u64,
    queue_limit_jobs: u64,
    max_queue_depth: u64,
    max_rss_bytes: u64,
    max_open_files: u64,
    peak_samples: u64,
    peak_sample_misses: u64,
    backlog_events_at_resume: u64,
    drain_s: f64,
    drain_events_per_s: f64,
    request_bytes: u64,
    identity_total: u64,
    identity_windows_exact: u64,
    restart: struct { sequence_before: u64, sequence_after: u64, identity_total: u64, identity_windows_exact: u64 },
};

fn overload(io: std.Io, a: std.mem.Allocator, binary: []const u8, work: []const u8, capacity: f64) !Overload {
    var service: Service = undefined;
    try service.start(io, a, binary, work, "overload");
    var running = true;
    defer if (running) service.stop() catch {};
    try service.configure(a, false);
    const r_over = @max(4.0 * baseline_events_per_s, 4.0 * capacity);
    const over_interval: u64 = @intFromFloat(@as(f64, batch_events) * std.time.ns_per_s / r_over);
    const window_s = overloadWindowS(capacity);
    const warm_ns = 5 * std.time.ns_per_s;
    const over_end_ns = warm_ns + window_s * std.time.ns_per_s;
    const due = try schedule(a, &.{ .{ warm_ns, baseline_interval_ns }, .{ window_s * std.time.ns_per_s, over_interval }, .{ 10 * std.time.ns_per_s, baseline_interval_ns } });
    var load = newLoad(io, &service, 1);
    load.due_ns = due;
    // Sample the child and queue every 250 ms during the run.
    var peaks: Peaks = .{ .service = &service, .load = &load };
    var sampler = try io.concurrent(Peaks.run, .{&peaks});
    try runProducers(&load, overload_producers, true);
    peaks.done.store(true, .release);
    try sampler.await(io);

    var admitted = std.array_list.Managed(u64).init(a);
    var e2e = std.array_list.Managed(u64).init(a);
    var timeline: [30]u64 = @splat(0); // first window_s entries used
    var over_acks: usize = 0;
    var backlog: u64 = 0;
    var last_backlog_ack: u64 = over_end_ns;
    var max_attempts: u64 = 0;
    for (load.acks.items) |ack| {
        try admitted.append(ack.admitted_ns);
        try e2e.append(ack.acked_ns - ack.created_ns);
        max_attempts = @max(max_attempts, ack.attempts);
        if (ack.acked_ns >= warm_ns and ack.acked_ns < over_end_ns) {
            over_acks += 1;
            timeline[(ack.acked_ns - warm_ns) / std.time.ns_per_s] += batch_events;
        }
        if (ack.created_ns < over_end_ns and ack.acked_ns >= over_end_ns) {
            backlog += batch_events;
            last_backlog_ack = @max(last_backlog_ack, ack.acked_ns);
        }
    }
    const drain_s = @as(f64, @floatFromInt(last_backlog_ack - over_end_ns)) / std.time.ns_per_s;
    const final = try service.status(a);
    const admission = final.get("admission").?.object;
    const identity = try service.identityWindows(a, 1000);
    const sequence = try number(final, "durable_position");
    try service.stop();
    running = false;
    var reopened: Service = undefined;
    try reopened.start(io, a, binary, work, "overload");
    defer reopened.stop() catch {};
    const after = try reopened.status(a);
    const identity_after = try reopened.identityWindows(a, 2000);
    return .{
        .capacity_events_per_s = capacity,
        .offered_events_per_s = r_over,
        .window_s = window_s,
        .producers = overload_producers,
        .outbox_batches = outbox_batches,
        .scheduled_new_batches = due.len,
        .offered_new_batches = load.offered_new.load(.acquire),
        .source_deferred_batches = load.source_deferred.load(.acquire),
        .attempted_requests = load.attempts.load(.acquire),
        .acknowledged_batches = load.acks.items.len,
        .accepted_events = load.accepted.load(.acquire),
        .duplicate_events = load.duplicates.load(.acquire),
        .refused_503 = load.refused.load(.acquire),
        .transport_errors = load.transport_errors.load(.acquire),
        .reconnects = load.reconnects.load(.acquire),
        .goodput_events_per_s = @as(f64, @floatFromInt(over_acks * batch_events)) / @as(f64, @floatFromInt(window_s)),
        .goodput_timeline_events_per_s = try a.dupe(u64, timeline[0..window_s]),
        .admitted_ack = try distribution(a, admitted.items),
        .end_to_end = try distribution(a, e2e.items),
        .retry_after_ms = try distribution(a, try scaled(a, load.retry_hints.items)),
        .max_attempts = max_attempts,
        .queue_wait_p99_us = try number(admission, "wait_p99_us"),
        .queue_wait_max_us = try number(admission, "wait_max_us"),
        .queue_limit_jobs = try number(admission, "limit_jobs"),
        .max_queue_depth = peaks.max_queue,
        .max_rss_bytes = peaks.max_rss,
        .max_open_files = peaks.max_files,
        .peak_samples = peaks.samples,
        .peak_sample_misses = peaks.misses,
        .backlog_events_at_resume = backlog,
        .drain_s = drain_s,
        .drain_events_per_s = if (drain_s > 0) @as(f64, @floatFromInt(backlog)) / drain_s else 0,
        .request_bytes = load.request_bytes.load(.acquire),
        .identity_total = identity.total,
        .identity_windows_exact = identity.windows_exact,
        .restart = .{ .sequence_before = sequence, .sequence_after = try number(after, "durable_position"), .identity_total = identity_after.total, .identity_windows_exact = identity_after.windows_exact },
    };
}

fn scaled(a: std.mem.Allocator, millis: []const u64) ![]u64 {
    const out = try a.alloc(u64, millis.len);
    for (millis, out) |m, *o| o.* = m * std.time.ns_per_ms;
    return out;
}

const Peaks = struct {
    service: *Service,
    load: *Load,
    done: std.atomic.Value(bool) = .init(false),
    max_queue: u64 = 0,
    max_rss: u64 = 0,
    max_files: u64 = 0,
    samples: u64 = 0,
    misses: u64 = 0,

    fn run(self: *Peaks) anyerror!void {
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        while (!self.done.load(.acquire)) {
            const s = sample(self.service, arena.allocator(), 0) catch {
                self.misses += 1;
                continue;
            };
            self.samples += 1;
            self.max_queue = @max(self.max_queue, s.queue_depth);
            self.max_rss = @max(self.max_rss, s.rss_bytes);
            self.max_files = @max(self.max_files, s.open_files);
            _ = arena.reset(.retain_capacity);
            try std.Io.sleep(self.load.io, .fromMilliseconds(250), .awake);
        }
    }
};

const Soak = struct {
    duration_s: u64,
    offered_events_per_s: u64,
    acknowledged_batches: usize,
    accepted_events: u64,
    duplicate_events: u64,
    refused_503: u64,
    transport_errors: u64,
    admitted_ack: Distribution,
    /// Batches created in minutes 2-10, after the first pass over the pool.
    admitted_ack_steady: Distribution,
    /// Batches created in the first 40 s: the first, novel pass over the pool.
    admitted_ack_first_pass: Distribution,
    /// Per-second rolling-window query and CRUD round trips (CRUD includes its status head lookups).
    query_rtt: Distribution,
    crud_rtt: Distribution,
    backup_rtt: Distribution,
    backups_ok: u64,
    backups_rejected: u64,
    crud_ok: u64,
    crud_conflict_retries: u64,
    window_values: []const u64,
    samples: []const Sample,
    caps: struct { receipts: u64, main_records: u64, journal_bytes: u64 },
    identity_total: u64,
    restart: struct { sequence_before: u64, sequence_after: u64, identity_total: u64 },
};

fn soak(io: std.Io, a: std.mem.Allocator, binary: []const u8, work: []const u8, duration_s: u64) !Soak {
    var service: Service = undefined;
    try service.start(io, a, binary, work, "soak");
    var running = true;
    defer if (running) service.stop() catch {};
    try service.configure(a, true);
    const due = try schedule(a, &.{.{ duration_s * std.time.ns_per_s, baseline_interval_ns }});
    var load = newLoad(io, &service, 2);
    load.due_ns = due;
    var producers = try io.concurrent(runProducers, .{ &load, soak_producers, true });
    var samples = std.array_list.Managed(Sample).init(a);
    var windows = std.array_list.Managed(u64).init(a);
    var backups_ok: u64 = 0;
    var backups_rejected: u64 = 0;
    var crud_ok: u64 = 0;
    var crud_retries: u64 = 0;
    var query_ns = std.array_list.Managed(u64).init(a);
    var crud_ns = std.array_list.Managed(u64).init(a);
    var backup_ns = std.array_list.Managed(u64).init(a);
    var tick: u64 = 1;
    while (tick <= duration_s) : (tick += 1) {
        try sleepNs(io, (tick * std.time.ns_per_s) -| nowNs(io, load.start));
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        const t = arena.allocator();
        // Rolling 5 s event-time window; the 20k pool spans 40 s of event time.
        const end_ms: i64 = 1000 + @as(i64, @intCast(tick * 1000));
        const query_began = nowNs(io, load.start);
        try windows.append(try service.analytics(t, 10_000 + tick, end_ms - 5000, end_ms));
        try query_ns.append(nowNs(io, load.start) - query_began);
        // One CRUD update per second: create, patch, then delete each note.
        const step = tick + 2;
        const doc = step / 3;
        const Crud = struct { op: []const u8, args: []const u8 };
        const crud: Crud = switch (step % 3) {
            0 => .{ .op = "create", .args = try std.fmt.allocPrint(t, "{{\"collection\":\"notes\",\"id\":\"n{d}\",\"body\":{{\"title\":\"t{d}\"}}}}", .{ doc, tick }) },
            1 => .{ .op = "patch", .args = try std.fmt.allocPrint(t, "{{\"collection\":\"notes\",\"id\":\"n{d}\",\"set\":{{\"title\":\"u{d}\"}}}}", .{ doc, tick }) },
            else => .{ .op = "delete", .args = try std.fmt.allocPrint(t, "{{\"collection\":\"notes\",\"id\":\"n{d}\"}}", .{doc}) },
        };
        const crud_began = nowNs(io, load.start);
        crud_retries += try service.command(t, 50_000 + tick, 1, crud.op, crud.args);
        try crud_ns.append(nowNs(io, load.start) - crud_began);
        crud_ok += 1;
        if (tick % 120 == 0 and tick < duration_s) {
            var id: [16]u8 = .{0xb0} ** 16;
            std.mem.writeInt(u64, id[0..8], tick, .little);
            const backup_began = nowNs(io, load.start);
            const reply = try service.send(t, service.commandRequest(id, 1, null, "backup", "{}"), 60_000);
            try backup_ns.append(nowNs(io, load.start) - backup_began);
            const parsed = try std.json.parseFromSliceLeaky(Value, t, reply, .{});
            if (parsed.object.get("ok").?.bool) backups_ok += 1 else backups_rejected += 1;
        }
        if (tick % 5 == 0) try samples.append(try sample(&service, a, tick * 1000));
    }
    try producers.await(io);
    var admitted = std.array_list.Managed(u64).init(a);
    var steady = std.array_list.Managed(u64).init(a);
    var first_pass = std.array_list.Managed(u64).init(a);
    for (load.acks.items) |ack| {
        try admitted.append(ack.admitted_ns);
        if (ack.created_ns >= 120 * std.time.ns_per_s) try steady.append(ack.admitted_ns);
        if (ack.created_ns < 40 * std.time.ns_per_s) try first_pass.append(ack.admitted_ns);
    }
    const final = try service.status(a);
    const resources = final.get("resources").?.object;
    const total = try service.analytics(a, 90_000, 0, 1000 + 2 * pool);
    const sequence = try number(final, "durable_position");
    try service.stop();
    running = false;
    var reopened: Service = undefined;
    try reopened.start(io, a, binary, work, "soak");
    defer reopened.stop() catch {};
    return .{
        .duration_s = duration_s,
        .offered_events_per_s = baseline_events_per_s,
        .acknowledged_batches = load.acks.items.len,
        .accepted_events = load.accepted.load(.acquire),
        .duplicate_events = load.duplicates.load(.acquire),
        .refused_503 = load.refused.load(.acquire),
        .transport_errors = load.transport_errors.load(.acquire),
        .admitted_ack = try distribution(a, admitted.items),
        .admitted_ack_steady = try distribution(a, steady.items),
        .admitted_ack_first_pass = try distribution(a, first_pass.items),
        .query_rtt = try distribution(a, query_ns.items),
        .crud_rtt = try distribution(a, crud_ns.items),
        .backup_rtt = try distribution(a, backup_ns.items),
        .backups_ok = backups_ok,
        .backups_rejected = backups_rejected,
        .crud_ok = crud_ok,
        .crud_conflict_retries = crud_retries,
        .window_values = windows.items,
        .samples = samples.items,
        .caps = .{ .receipts = try number(resources, "receipt_cap"), .main_records = try number(resources, "record_cap"), .journal_bytes = try number(resources, "journal_cap_bytes") },
        .identity_total = total,
        .restart = .{ .sequence_before = sequence, .sequence_after = try number(try reopened.status(a), "durable_position"), .identity_total = try reopened.analytics(a, 90_001, 0, 1000 + 2 * pool) },
    };
}

fn median3u(v: [3]u64) u64 {
    var s = v;
    if (s[0] > s[1]) std.mem.swap(u64, &s[0], &s[1]);
    if (s[1] > s[2]) std.mem.swap(u64, &s[1], &s[2]);
    if (s[0] > s[1]) std.mem.swap(u64, &s[0], &s[1]);
    return s[1];
}

fn median3f(v: [3]f64) f64 {
    var s = v;
    if (s[0] > s[1]) std.mem.swap(f64, &s[0], &s[1]);
    if (s[1] > s[2]) std.mem.swap(f64, &s[1], &s[2]);
    if (s[0] > s[1]) std.mem.swap(f64, &s[0], &s[1]);
    return s[1];
}

fn cv3(v: [3]f64) f64 {
    const mean = (v[0] + v[1] + v[2]) / 3.0;
    if (mean == 0) return 0;
    var acc: f64 = 0;
    for (v) |x| acc += (x - mean) * (x - mean);
    return @sqrt(acc / 3.0) / mean;
}

fn seedNotes(service: *Service, a: std.mem.Allocator) !u64 {
    var made: u64 = 0;
    while (made < candidate_target) {
        const n = @min(@as(u64, 100), candidate_target - made);
        var body: std.Io.Writer.Allocating = .init(a);
        try body.writer.writeAll("{\"items\":[");
        for (0..n) |j| {
            if (j != 0) try body.writer.writeAll(",");
            const id = made + j;
            try body.writer.print("{{\"operation\":\"create\",\"arguments\":{{\"collection\":\"notes\",\"id\":\"c{d:0>4}\",\"body\":{{\"title\":\"candidate {d:0>4}\"}}}}}}", .{ id, id });
        }
        try body.writer.writeAll("]}");
        _ = try service.command(a, 70_000 + made, 1, "batch", body.written());
        made += n;
    }
    const resources = (try service.status(a)).get("resources").?.object;
    return number(resources, "main_records");
}

const BaselineRestart = struct { sequence_before: u64, sequence_after: u64, identity_total: u64, identity_windows_exact: u64 };
const BaselineRun = struct {
    duration_s: u64,
    offered_events_per_s: u64,
    offered_events: u64,
    acknowledged_batches: usize,
    accepted_events: u64,
    duplicate_events: u64,
    refused_503: u64,
    transport_errors: u64,
    pending_events: u64,
    candidate_records: u64,
    viewport_limit: u64,
    viewport_returned: u64,
    queries_ok: u64,
    crud_ok: u64,
    achieved_events_per_s: f64,
    admitted_ack_steady: Distribution,
    read_rtt_steady: Distribution,
    crud_rtt_steady: Distribution,
    max_rss_bytes: u64,
    identity_total: u64,
    identity_windows_exact: u64,
    restart: BaselineRestart,
};

fn baselineRun(io: std.Io, a: std.mem.Allocator, binary: []const u8, work: []const u8, name: []const u8, native_visual: ?[]const u8, native_telemetry: ?[]const u8, native_automation: ?[]const u8) !BaselineRun {
    var service: Service = undefined;
    try service.start(io, a, binary, work, name);
    var running = true;
    defer if (running) service.stop() catch {};
    try service.configure(a, true);
    const candidates = try seedNotes(&service, a);
    var visual_child: ?std.process.Child = null;
    var automation_child: ?std.process.Child = null;
    defer {
        if (automation_child) |*child| {
            std.posix.kill(child.id.?, .TERM) catch {};
            _ = child.wait(io) catch {};
        }
        if (visual_child) |*child| {
            std.posix.kill(child.id.?, .TERM) catch {};
            _ = child.wait(io) catch {};
        }
    }
    if (native_visual) |visual_bin| {
        const telemetry_path = native_telemetry orelse return error.InvalidArguments;
        visual_child = try std.process.spawn(io, .{
            .argv = &.{ visual_bin, "--connect", service.store_path, "--telemetry", telemetry_path },
            .stdout = .ignore,
            .stderr = .inherit,
        });
        try sleepNs(io, 2 * std.time.ns_per_s);
        if (native_automation) |script| {
            automation_child = try std.process.spawn(io, .{
                .argv = &.{ "python3", script, "--seconds", "40" },
                .stdout = .ignore,
                .stderr = .inherit,
            });
        }
    }
    const due = try a.alloc(u64, baseline_batches);
    for (due, 0..) |*slot, i| slot.* = @as(u64, @intCast(i)) * baseline_interval_ns;
    var load = newLoad(io, &service, 1);
    load.due_ns = due;
    load.event_limit = pool;
    var producers = try io.concurrent(runProducers, .{ &load, @as(usize, 1), true });
    var read_ns: std.array_list.Managed(u64) = .init(a);
    var crud_ns: std.array_list.Managed(u64) = .init(a);
    var viewport_min: u64 = std.math.maxInt(u64);
    var queries_ok: u64 = 0;
    var crud_ok: u64 = 0;
    var max_rss: u64 = 0;
    var tick: u64 = 1;
    while (tick <= baseline_seconds) : (tick += 1) {
        try sleepNs(io, (tick * std.time.ns_per_s) -| nowNs(io, load.start));
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        const t = arena.allocator();
        const read_began = nowNs(io, load.start);
        const rows = (try service.queryOk(t, 200_000 + tick, 1, "query", "{\"collection\":\"notes\",\"limit\":\"50\",\"sort\":{\"field\":\"title\",\"descending\":false}}")).object.get("result").?.array.items.len;
        const end_ms: i64 = 1000 + @as(i64, @intCast(tick * 1000));
        _ = try service.analytics(t, 210_000 + tick, end_ms - 1000, end_ms);
        if (tick > 5) try read_ns.append(nowNs(io, load.start) - read_began);
        viewport_min = @min(viewport_min, rows);
        queries_ok += 2;
        const doc = tick;
        const crud_began = nowNs(io, load.start);
        _ = try service.command(t, 220_000 + tick, 1, "create", try std.fmt.allocPrint(t, "{{\"collection\":\"notes\",\"id\":\"n{d}\",\"body\":{{\"title\":\"t{d}\"}}}}", .{ doc, tick }));
        if (tick > 5) try crud_ns.append(nowNs(io, load.start) - crud_began);
        crud_ok += 1;
        max_rss = @max(max_rss, (try processSample(&service)).rss_bytes);
    }
    try producers.await(io);
    var steady: std.array_list.Managed(u64) = .init(a);
    for (load.acks.items) |ack| if (ack.created_ns >= 5 * std.time.ns_per_s) try steady.append(ack.admitted_ns);
    const offered = load.offered_events.load(.acquire);
    const accepted = load.accepted.load(.acquire);
    const duplicates = load.duplicates.load(.acquire);
    const identity = try service.identityWindows(a, 230_000);
    const sequence = try number(try service.status(a), "durable_position");
    try service.stop();
    running = false;
    var reopened: Service = undefined;
    try reopened.start(io, a, binary, work, name);
    defer reopened.stop() catch {};
    const identity_after = try reopened.identityWindows(a, 240_000);
    return .{
        .duration_s = baseline_seconds,
        .offered_events_per_s = baseline_events_per_s,
        .offered_events = offered,
        .acknowledged_batches = load.acks.items.len,
        .accepted_events = accepted,
        .duplicate_events = duplicates,
        .refused_503 = load.refused.load(.acquire),
        .transport_errors = load.transport_errors.load(.acquire),
        .pending_events = offered -| (accepted + duplicates),
        .candidate_records = candidates,
        .viewport_limit = viewport_limit,
        .viewport_returned = if (viewport_min == std.math.maxInt(u64)) 0 else viewport_min,
        .queries_ok = queries_ok,
        .crud_ok = crud_ok,
        .achieved_events_per_s = @as(f64, @floatFromInt(accepted)) / @as(f64, @floatFromInt(baseline_seconds)),
        .admitted_ack_steady = try distribution(a, steady.items),
        .read_rtt_steady = try distribution(a, read_ns.items),
        .crud_rtt_steady = try distribution(a, crud_ns.items),
        .max_rss_bytes = max_rss,
        .identity_total = identity.total,
        .identity_windows_exact = identity.windows_exact,
        .restart = .{
            .sequence_before = sequence,
            .sequence_after = try number(try reopened.status(a), "durable_position"),
            .identity_total = identity_after.total,
            .identity_windows_exact = identity_after.windows_exact,
        },
    };
}

const Baseline = struct {
    runs: [3]BaselineRun,
    achieved_events_per_s: f64,
    cv: f64,
};

fn baseline(io: std.Io, a: std.mem.Allocator, binary: []const u8, work: []const u8, native_visual: ?[]const u8, native_telemetry_dir: ?[]const u8, native_automation: ?[]const u8) !Baseline {
    var runs: [3]BaselineRun = undefined;
    var rates: [3]f64 = undefined;
    for (&runs, &rates, 0..) |*run, *rate, i| {
        const name = try std.fmt.allocPrint(a, "baseline-{d}", .{i});
        const telemetry = if (native_telemetry_dir) |dir|
            try std.fmt.allocPrint(a, "{s}/baseline-{d}.txt", .{ dir, i })
        else
            null;
        run.* = try baselineRun(io, a, binary, work, name, native_visual, telemetry, native_automation);
        rate.* = run.achieved_events_per_s;
        std.debug.print("baseline run={d} achieved={d:.1} accepted={d} p95_ack_ms={d:.2} p95_read_ms={d:.2} identity={d}/{d}\n", .{ i, rate.*, run.accepted_events, run.admitted_ack_steady.p95_ms, run.read_rtt_steady.p95_ms, run.identity_windows_exact, run.identity_total });
    }
    return .{ .runs = runs, .achieved_events_per_s = median3f(rates), .cv = cv3(rates) };
}

const BranchRun = struct {
    cycles: u64,
    active_branch_cap: u64,
    branch_slots: u64,
    duration_ns: u64,
    writes_progress: bool,
    pinned_value: u64,
    stable_reads: u64,
    descendant_ok: bool,
    rss_after_10: u64,
    rss_after_100: u64,
    rss_after_release: u64,
    declared_bound_bytes: u64,
    restart_sequence_before: u64,
    restart_sequence_after: u64,
    restart_descendant_ok: bool,
    /// Pinned-window analytics on a second connection while cycles run, using
    /// a required `pin_snapshot` lease (sprint 36 provenance).
    concurrent_reads: u64,
    concurrent_stable: u64,
    concurrent_failures: u64,
    ingested_outside_window: u64,
    pin_lease_used: bool,
    pin_ttl_ms: u64,
    pin_released: bool,
};

const PinnedReader = struct {
    service: *Service,
    pinned: u64,
    lease_id: ?[]const u8 = null,
    done: std.atomic.Value(bool) = .init(false),
    reads: u64 = 0,
    stable: u64 = 0,
    failures: u64 = 0,

    fn run(self: *PinnedReader) anyerror!void {
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        var seed: u64 = 400_000;
        while (!self.done.load(.acquire)) : (seed += 1) {
            defer _ = arena.reset(.retain_capacity);
            const value = self.service.analyticsLease(arena.allocator(), seed, 1000, 1000 + batch_events, self.lease_id) catch {
                self.failures += 1;
                try std.Io.sleep(self.service.io, .fromMilliseconds(5), .awake);
                continue;
            };
            self.reads += 1;
            if (value == self.pinned) self.stable += 1;
        }
    }
};

fn ingestOutsideWindow(service: *Service, a: std.mem.Allocator, cycle: u64) !void {
    // Tagged so it never collides with command (seed, conflicts) or analytics ids.
    var id: [16]u8 = undefined;
    std.mem.writeInt(u64, id[0..8], cycle, .little);
    const body = try std.fmt.allocPrint(a, "{{\"source_id\":\"one\",\"events\":[{{\"event_id\":\"evt-cycle-{d:0>4}\",\"metric_id\":\"count\",\"metric_version\":\"1\",\"units\":\"1\",\"event_time_ms\":\"{d}\",\"kind\":\"raw\"}}]}}", .{ cycle, 5000 + @as(i64, @intCast(cycle)) });
    std.mem.writeInt(u64, id[8..16], 0x4545_0000_0000_0000, .little);
    const request = service.commandRequest(id, 1, null, "ingest_events", body);
    var attempt: u64 = 0;
    while (attempt < 50) : (attempt += 1) {
        const reply = try service.send(a, request, 30_000);
        const parsed = try std.json.parseFromSliceLeaky(Value, a, reply, .{});
        if (parsed.object.get("ok").?.bool) return;
        const code = try field(parsed.object.get("error").?.object, "code");
        if (!std.mem.eql(u8, code, "busy")) {
            logRejection("ingest_events", reply);
            return error.IngestRejected;
        }
        try std.Io.sleep(service.io, .fromMilliseconds(5), .awake);
    }
    return error.IngestStarved;
}

fn grandchildTitle(service: *Service, a: std.mem.Allocator, seed: u64) ![]const u8 {
    const parsed = try service.queryOk(a, seed, 4, "get", "{\"collection\":\"notes\",\"id\":\"grandchild\"}");
    const body = parsed.object.get("result").?.object.get("body").?.object;
    return field(body, "title");
}

fn branchRun(io: std.Io, a: std.mem.Allocator, binary: []const u8, work: []const u8, name: []const u8) !BranchRun {
    var service: Service = undefined;
    try service.start(io, a, binary, work, name);
    var running = true;
    defer if (running) service.stop() catch {};
    try service.configure(a, true);
    var ingest: std.Io.Writer.Allocating = .init(a);
    try ingest.writer.writeAll("{\"source_id\":\"one\",\"events\":[");
    for (0..batch_events) |j| {
        if (j != 0) try ingest.writer.writeAll(",");
        try ingest.writer.print("{{\"event_id\":\"evt-{d:0>6}\",\"metric_id\":\"count\",\"metric_version\":\"1\",\"units\":\"1\",\"event_time_ms\":\"{d}\",\"kind\":\"raw\"}}", .{ j, 1000 + @as(i64, @intCast(j)) });
    }
    try ingest.writer.writeAll("]}");
    const ingest_id: [16]u8 = .{0x44} ** 16;
    const ingest_reply = try service.send(a, service.commandRequest(ingest_id, 1, null, "ingest_events", ingest.written()), 30_000);
    const ingest_parsed = try std.json.parseFromSliceLeaky(Value, a, ingest_reply, .{});
    if (!ingest_parsed.object.get("ok").?.bool) return error.IngestRejected;
    const pinned = try service.analytics(a, 300_000, 1000, 1000 + batch_events);
    const lease_id = try service.pinSnapshot(a, 300_050);
    _ = try service.command(a, 300_001, 1, "fork", "{\"target_branch_id\":\"3\"}");
    _ = try service.command(a, 300_002, 3, "create", "{\"collection\":\"notes\",\"id\":\"child\",\"body\":{\"title\":\"child-edit\"}}");
    _ = try service.command(a, 300_003, 3, "fork", "{\"target_branch_id\":\"4\"}");
    _ = try service.command(a, 300_004, 4, "create", "{\"collection\":\"notes\",\"id\":\"grandchild\",\"body\":{\"title\":\"grandchild-edit\"}}");
    const head_before = try number(try service.status(a), "main_head");
    var stable: u64 = 0;
    var ingested: u64 = 0;
    var rss_10: u64 = 0;
    var rss_100: u64 = 0;
    var reader: PinnedReader = .{ .service = &service, .pinned = pinned, .lease_id = lease_id };
    var reading = try io.concurrent(PinnedReader.run, .{&reader});
    var reader_live = true;
    defer if (reader_live) {
        reader.done.store(true, .release);
        reading.await(io) catch {};
    };
    const started = std.Io.Clock.Timestamp.now(io, .awake);
    for (0..branch_cycles) |raw| {
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        const t = arena.allocator();
        const i: u64 = @intCast(raw);
        const target: u64 = 10 + i;
        _ = try service.command(t, 310_000 + i, 1, "fork", try std.fmt.allocPrint(t, "{{\"target_branch_id\":\"{d}\"}}", .{target}));
        _ = try service.command(t, 320_000 + i, target, "create", "{\"collection\":\"notes\",\"id\":\"edit\",\"body\":{\"title\":\"cycle\"}}");
        _ = try service.command(t, 330_000 + i, target, "drop", "{}");
        _ = try service.command(t, 340_000 + i, 1, "create", try std.fmt.allocPrint(t, "{{\"collection\":\"notes\",\"id\":\"p{d}\",\"body\":{{\"title\":\"tick\"}}}}", .{i}));
        try ingestOutsideWindow(&service, t, i);
        ingested += 1;
        if (try service.analytics(t, 350_000 + i, 1000, 1000 + batch_events) == pinned) stable += 1;
        if (raw == 9) rss_10 = (try processSample(&service)).rss_bytes;
        if (raw + 1 == branch_cycles) rss_100 = (try processSample(&service)).rss_bytes;
    }
    const duration_ns = awakeNs(io, started);
    reader.done.store(true, .release);
    reader_live = false;
    try reading.await(io);
    try service.releaseSnapshot(a, 300_060, lease_id);
    const descendant = std.mem.eql(u8, try grandchildTitle(&service, a, 360_000), "grandchild-edit");
    const head_after = try number(try service.status(a), "main_head");
    const listed = try service.queryOk(a, 360_001, 1, "branches", "{}");
    const slots: u64 = @intCast(listed.object.get("result").?.object.get("branches").?.array.items.len);
    const rss_release = (try processSample(&service)).rss_bytes;
    const sequence = try number(try service.status(a), "durable_position");
    try service.stop();
    running = false;
    var reopened: Service = undefined;
    try reopened.start(io, a, binary, work, name);
    defer reopened.stop() catch {};
    return .{
        .cycles = branch_cycles,
        .active_branch_cap = branch_cap,
        .branch_slots = slots,
        .duration_ns = duration_ns,
        .writes_progress = head_after > head_before,
        .pinned_value = pinned,
        .stable_reads = stable,
        .descendant_ok = descendant,
        .rss_after_10 = rss_10,
        .rss_after_100 = rss_100,
        .rss_after_release = rss_release,
        .declared_bound_bytes = retained_bound_bytes,
        .restart_sequence_before = sequence,
        .restart_sequence_after = try number(try reopened.status(a), "durable_position"),
        .restart_descendant_ok = std.mem.eql(u8, try grandchildTitle(&reopened, a, 360_002), "grandchild-edit"),
        .concurrent_reads = reader.reads,
        .concurrent_stable = reader.stable,
        .concurrent_failures = reader.failures,
        .ingested_outside_window = ingested,
        .pin_lease_used = true,
        .pin_ttl_ms = 30_000,
        .pin_released = true,
    };
}

fn awakeNs(io: std.Io, started: Timestamp) u64 {
    return @intCast(@max(started.durationTo(Timestamp.now(io, .awake)).raw.nanoseconds, 0));
}

const Branches = struct {
    runs: [3]BranchRun,
    duration_ns: u64,
    cv: f64,
};

fn branches(io: std.Io, a: std.mem.Allocator, binary: []const u8, work: []const u8) !Branches {
    var runs: [3]BranchRun = undefined;
    var durations: [3]f64 = undefined;
    var raw: [3]u64 = undefined;
    for (&runs, &durations, &raw, 0..) |*run, *duration, *ns, i| {
        const name = try std.fmt.allocPrint(a, "branches-{d}", .{i});
        run.* = try branchRun(io, a, binary, work, name);
        ns.* = run.duration_ns;
        duration.* = @floatFromInt(run.duration_ns);
        std.debug.print("branches run={d} duration_ms={d} stable={d} concurrent={d}/{d} failures={d} descendant={} slots={d} rss_delta={d}\n", .{ i, run.duration_ns / std.time.ns_per_ms, run.stable_reads, run.concurrent_stable, run.concurrent_reads, run.concurrent_failures, run.descendant_ok, run.branch_slots, run.rss_after_100 -| run.rss_after_10 });
    }
    return .{ .runs = runs, .duration_ns = median3u(raw), .cv = cv3(durations) };
}

const Host = struct { machine: []const u8, cpu_count: usize, os: []const u8, build: []const u8, durability: []const u8, artifact_sha256: []const u8 };

fn sha256File(io: std.Io, a: std.mem.Allocator, path: []const u8) ![64]u8 {
    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, a, .limited(256 * 1024 * 1024));
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
    return std.fmt.bytesToHex(digest, .lower);
}

pub fn main(init: std.process.Init) !void {
    const a = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(a);
    if (args.len < 4) {
        std.debug.print("usage: rural-service-driver <rural-binary> <work-dir> <output.json> [--phases=...] [--capacity=...] [--soak-seconds=...] [--calibration=...] [--native-visual=<bin>] [--native-telemetry-dir=<dir>] [--native-automation=<script>]\n", .{});
        return error.InvalidArguments;
    }
    var phases: []const u8 = "calibration,overload,baseline,branches,soak";
    var capacity: ?f64 = null;
    var soak_seconds: u64 = 600;
    var warmup_s: u64 = 5;
    var measure_s: u64 = 20;
    var native_visual: ?[]const u8 = null;
    var native_telemetry_dir: ?[]const u8 = null;
    var native_automation: ?[]const u8 = null;
    for (args[4..]) |arg| {
        if (std.mem.startsWith(u8, arg, "--phases=")) phases = arg["--phases=".len..] else if (std.mem.startsWith(u8, arg, "--capacity=")) {
            capacity = try std.fmt.parseFloat(f64, arg["--capacity=".len..]);
        } else if (std.mem.startsWith(u8, arg, "--soak-seconds=")) {
            soak_seconds = try std.fmt.parseInt(u64, arg["--soak-seconds=".len..], 10);
        } else if (std.mem.startsWith(u8, arg, "--calibration=")) {
            var parts = std.mem.splitScalar(u8, arg["--calibration=".len..], ',');
            warmup_s = try std.fmt.parseInt(u64, parts.next().?, 10);
            measure_s = try std.fmt.parseInt(u64, parts.next() orelse return error.InvalidArguments, 10);
        } else if (std.mem.startsWith(u8, arg, "--native-visual=")) {
            native_visual = arg["--native-visual=".len..];
        } else if (std.mem.startsWith(u8, arg, "--native-telemetry-dir=")) {
            native_telemetry_dir = arg["--native-telemetry-dir=".len..];
        } else if (std.mem.startsWith(u8, arg, "--native-automation=")) {
            native_automation = arg["--native-automation=".len..];
        } else return error.InvalidArguments;
    }
    if ((native_visual == null) != (native_telemetry_dir == null)) return error.InvalidArguments;
    const binary = args[1];
    const work = args[2];
    try std.Io.Dir.cwd().createDirPath(io, work);
    if (native_telemetry_dir) |dir| try std.Io.Dir.cwd().createDirPath(io, dir);
    const wants = struct {
        fn has(list: []const u8, name: []const u8) bool {
            var it = std.mem.splitScalar(u8, list, ',');
            while (it.next()) |item| if (std.mem.eql(u8, item, name)) return true;
            return false;
        }
    }.has;
    const began = Timestamp.now(io, .real);
    const artifact = try sha256File(io, a, binary);
    const native_artifact: ?[64]u8 = if (native_visual) |path| try sha256File(io, a, path) else null;
    const calibration: ?Calibration = if (wants(phases, "calibration")) try calibrate(io, a, binary, work, warmup_s, measure_s) else null;
    if (calibration) |c| capacity = c.capacity_events_per_s;
    const over: ?Overload = if (wants(phases, "overload")) try overload(io, a, binary, work, capacity orelse return error.CapacityRequired) else null;
    const base: ?Baseline = if (wants(phases, "baseline")) try baseline(io, a, binary, work, native_visual, native_telemetry_dir, native_automation) else null;
    const branched: ?Branches = if (wants(phases, "branches")) try branches(io, a, binary, work) else null;
    const soaked: ?Soak = if (wants(phases, "soak")) try soak(io, a, binary, work, soak_seconds) else null;
    const report = .{
        .schema = "rural-p26-mixed-load/v2.1",
        .started_unix_ms = began.raw.toMilliseconds(),
        .session = .{
            .service_artifact_sha256 = &artifact,
            // |*hash| keeps a pointer into the optional payload; &optional.? would dangle.
            .native_artifact_sha256 = if (native_artifact) |*hash| hash else null,
            .phases = phases,
            .load_interval_clock = "awake",
            .native_sample_clock = "awake",
            .pin_ttl_ms = 30_000,
            .pin_max_per_connection = 64,
            .pin_max_per_service = 1_024,
        },
        .host = Host{ .machine = @tagName(@import("builtin").cpu.arch), .cpu_count = try std.Thread.getCpuCount(), .os = @tagName(@import("builtin").os.tag), .build = "ReleaseSafe", .durability = "fsync", .artifact_sha256 = &artifact },
        .parameters = .{ .batch_events = batch_events, .identity_pool = pool, .baseline_events_per_s = baseline_events_per_s, .slo_p95_ms = 50, .overload_factor = 4, .goodput_floor = 0.9, .drain_floor = 0.8, .cv_gate = 0.1, .admitted_p95_bound_ms = 200, .queue_wait_deadline_ms = 50, .admission_jobs = 12, .admission_bytes = 2 * 1024 * 1024, .kernel_backlog = 128, .workers = 16 },
        .calibration = calibration,
        .overload = over,
        .baseline = base,
        .branches = branched,
        .native = .{ .measured = false, .reason = "requires a GUI" },
        .soak = soaked,
    };
    const json = try std.json.Stringify.valueAlloc(a, report, .{ .whitespace = .indent_2 });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = args[3], .data = json });
    std.debug.print("wrote \"{f}\"\n", .{std.zig.fmtString(args[3])});
}

fn captureFixtureStatus(service: *Service, raw: []const u8) !void {
    var response = try rural.client.decode(std.testing.allocator, raw, "00000000000000000000000000000000");
    defer response.deinit();
    try service.captureStatus(&response);
}

test "load driver protocol captures batch identity and rebinds a retry to the same store" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var service: Service = undefined;
    service.identity.descriptor.store_id = @splat(0xab);
    service.identity.descriptor.session_id = @splat(0x11);
    try captureFixtureStatus(&service,
        \\{"protocol":"rural.prototype/2","request_id":"00000000000000000000000000000000","ok":true,"delivery_authority_epoch":"4","result":{"store_id":"abababababababababababababababab","session_id":"11111111111111111111111111111111","receipt_epoch":"37"}}
    );
    var load = newLoad(t.io, &service, 1);
    load.event_limit = 1;
    load.batch_seq.store(0x1234, .monotonic);
    const batch = try load.nextBatch(a);
    try t.expectEqual(.command, batch.request.route());
    const original = try batch.request.envelope(a, &service.identity);

    service.identity.descriptor.session_id = @splat(0x22);
    try captureFixtureStatus(&service,
        \\{"protocol":"rural.prototype/2","request_id":"00000000000000000000000000000000","ok":true,"result":{"store_id":"abababababababababababababababab","session_id":"22222222222222222222222222222222","receipt_epoch":"38"}}
    );
    const retry = try batch.request.envelope(a, &service.identity);
    for ([_][]const u8{ original, retry }, [_][]const u8{ "11111111111111111111111111111111", "22222222222222222222222222222222" }) |body, session_id| {
        const obj = (try std.json.parseFromSliceLeaky(Value, a, body, .{})).object;
        try t.expectEqualStrings("rural.prototype/2", try field(obj, "protocol"));
        try t.expectEqualStrings("abababababababababababababababab", try field(obj, "store_id"));
        try t.expectEqualStrings(session_id, try field(obj, "session_id"));
        try t.expectEqualStrings("37", try field(obj, "receipt_epoch"));
        try t.expectEqualStrings("34120000000000005a5a5a5a5a5a5a5a", try field(obj, "request_id"));
        try t.expectEqualStrings("1", try field(obj, "branch_id"));
        try t.expect(!obj.contains("expected_head"));
        try t.expectEqualStrings("ingest_events", try field(obj, "operation"));
        const args = obj.get("arguments").?.object;
        try t.expectEqualStrings("one", try field(args, "source_id"));
        const events = args.get("events").?.array.items;
        try t.expectEqual(1, events.len);
        try t.expectEqualStrings("evt-000000", try field(events[0].object, "event_id"));
        try t.expectEqualStrings("1000", try field(events[0].object, "event_time_ms"));
    }

    const fresh = service.commandRequest(@splat(0x33), 3, 12, "drop", "{}");
    const headed = (try std.json.parseFromSliceLeaky(Value, a, try fresh.envelope(a, &service.identity), .{})).object;
    try t.expectEqualStrings("38", try field(headed, "receipt_epoch"));
    try t.expectEqualStrings("33333333333333333333333333333333", try field(headed, "request_id"));
    try t.expectEqualStrings("3", try field(headed, "branch_id"));
    try t.expectEqualStrings("12", try field(headed, "expected_head"));
    service.identity.descriptor.store_id = @splat(0xcd);
    try t.expectError(error.StoreMismatch, batch.request.envelope(a, &service.identity));
}

test "load driver protocol routes queries without a receipt epoch and refuses mismatched status" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var service: Service = undefined;
    service.identity.descriptor.store_id = @splat(0x44);
    service.identity.descriptor.session_id = @splat(0x55);
    const status =
        \\{"protocol":"rural.prototype/2","request_id":"00000000000000000000000000000000","ok":true,"result":{"store_id":"44444444444444444444444444444444","session_id":"55555555555555555555555555555555","receipt_epoch":"29"}}
    ;
    try captureFixtureStatus(&service, status);
    const hostile = "line\n\x1b\"";
    const args = try std.json.Stringify.valueAlloc(a, .{ .collection = "notes", .id = hostile }, .{});
    const request = service.queryRequest(@splat(0x66), 4, "get", args);
    try t.expectEqual(.query, request.route());
    const obj = (try std.json.parseFromSliceLeaky(Value, a, try request.envelope(a, &service.identity), .{})).object;
    try t.expectEqualStrings("rural.prototype/2", try field(obj, "protocol"));
    try t.expectEqualStrings("44444444444444444444444444444444", try field(obj, "store_id"));
    try t.expectEqualStrings("55555555555555555555555555555555", try field(obj, "session_id"));
    try t.expectEqualStrings("66666666666666666666666666666666", try field(obj, "request_id"));
    try t.expectEqualStrings("4", try field(obj, "branch_id"));
    try t.expectEqualStrings("get", try field(obj, "operation"));
    try t.expect(!obj.contains("receipt_epoch"));
    try t.expect(!obj.contains("expected_head"));
    try t.expectEqualStrings(hostile, try field(obj.get("arguments").?.object, "id"));
    try t.expectFmt(
        \\driver "line\n\x1b\"" rejected: "line\n\x1b\""
    , "{f}", .{Rejection{ .operation = hostile, .reply = hostile }});

    service.identity.descriptor.session_id = @splat(0x77);
    try t.expectError(error.StaleDescriptor, captureFixtureStatus(&service, status));
    service.identity.descriptor.store_id = @splat(0x88);
    try t.expectError(error.StoreMismatch, captureFixtureStatus(&service, status));
}
