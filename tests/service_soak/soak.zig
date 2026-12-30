//! Service production qualification tests: fixed loopback --port flag,
//! systemd NOTIFY_SOCKET readiness + runtime descriptor ready field, and
//! configurable sustained-load soak with kill -9 + restart durability check.
const std = @import("std");
const builtin = @import("builtin");
const rural = @import("rural");
const testing = std.testing;
const io = testing.io;
const a = testing.allocator;
const Session = rural.client_session.Session;
const Value = std.json.Value;
const Timestamp = std.Io.Clock.Timestamp;
const executable = @import("build_options").rural_executable;

pub const SoakConfig = struct {
    writes_per_sec: u32 = 20,
    reads_per_sec: u32 = 50,
    pre_kill_ms: u64 = 1000,
    post_kill_ms: u64 = 500,
};

pub const LatencySummary = struct {
    count: usize,
    p50_us: u64,
    p95_us: u64,
};

pub const SoakReport = struct {
    writes_acked: usize,
    reads_ok: usize,
    errors: usize,
    peak_rss_kb: u64,
    write_latency: LatencySummary,
    read_latency: LatencySummary,
    lost_writes: usize,
};

const AckedWrite = struct {
    id: []u8,
    seq: u64,
    tag: []u8,
};

fn reserveLoopbackPort() !u16 {
    const addr: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var listener = try addr.listen(io, .{ .kernel_backlog = 1 });
    defer listener.deinit(io);
    return listener.socket.address.getPort();
}

fn readLine(reader: *std.Io.Reader) ![]const u8 {
    return (try reader.takeDelimiter('\n')) orelse error.EndOfStream;
}

fn formatServePortArg(buf: []u8, port: u16) ![]const u8 {
    return std.fmt.bufPrint(buf, "{d}", .{port});
}

fn readRssKb(pid: std.posix.pid_t) u64 {
    if (comptime builtin.os.tag != .linux) return 0;
    var path_buf: [64]u8 = undefined;
    const path = std.fmt.bufPrint(&path_buf, "/proc/{d}/status", .{pid}) catch return 0;
    var file = std.Io.Dir.openFileAbsolute(io, path, .{}) catch return 0;
    defer file.close(io);
    var buf: [8192]u8 = undefined;
    const len = file.readPositionalAll(io, &buf, 0) catch return 0;
    var lines = std.mem.splitScalar(u8, buf[0..len], '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "VmRSS:")) {
            var rest = std.mem.trim(u8, line["VmRSS:".len..], &std.ascii.whitespace);
            if (std.mem.indexOfScalar(u8, rest, ' ')) |space| rest = rest[0..space];
            return std.fmt.parseInt(u64, rest, 10) catch 0;
        }
    }
    return 0;
}

fn summarizeLatencies(samples: []u64) LatencySummary {
    if (samples.len == 0) return .{ .count = 0, .p50_us = 0, .p95_us = 0 };
    std.mem.sort(u64, samples, {}, std.sort.asc(u64));
    const p50_idx = ((samples.len * 50 + 99) / 100) - 1;
    const p95_idx = ((samples.len * 95 + 99) / 100) - 1;
    return .{
        .count = samples.len,
        .p50_us = samples[@min(p50_idx, samples.len - 1)],
        .p95_us = samples[@min(p95_idx, samples.len - 1)],
    };
}

const ManagedServe = struct {
    tmp: testing.TmpDir,
    store_name: []const u8,
    parent_rel_path: []u8,
    store_rel_path: []u8,
    child: ?std.process.Child = null,
    port: u16 = 0,

    fn init(store_name: []const u8) !ManagedServe {
        var tmp = testing.tmpDir(.{});
        errdefer tmp.cleanup();
        const parent_rel = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}", .{tmp.sub_path});
        errdefer a.free(parent_rel);
        const rel = try std.fmt.allocPrint(a, "{s}/{s}", .{ parent_rel, store_name });
        return .{ .tmp = tmp, .store_name = store_name, .parent_rel_path = parent_rel, .store_rel_path = rel };
    }

    fn deinit(self: *ManagedServe) void {
        if (self.child) |*c| c.kill(io);
        a.free(self.parent_rel_path);
        a.free(self.store_rel_path);
        self.tmp.cleanup();
    }

    fn start(self: *ManagedServe, port: u16, extra_env: ?*const std.process.Environ.Map) !Session {
        var port_buf: [16]u8 = undefined;
        const port_arg = try formatServePortArg(&port_buf, port);
        self.child = try std.process.spawn(io, .{
            .argv = &.{ executable, "serve", self.parent_rel_path, self.store_name, "--port", port_arg },
            .environ_map = extra_env,
            .stdin = .ignore,
            .stdout = .pipe,
            .stderr = .inherit,
        });
        errdefer if (self.child) |*c| {
            c.kill(io);
            self.child = null;
        };
        var buffer: [256]u8 = undefined;
        var reader = self.child.?.stdout.?.readerStreaming(io, &buffer);
        const line = try readLine(&reader.interface);
        const prefix = "http://127.0.0.1:";
        try testing.expect(std.mem.startsWith(u8, line, prefix));
        self.port = try std.fmt.parseInt(u16, line[prefix.len..], 10);
        if (port != 0) try testing.expectEqual(port, self.port);
        return try Session.load(a, io, self.store_rel_path);
    }

    fn stopTerm(self: *ManagedServe) !void {
        const c = &(self.child orelse return);
        try std.posix.kill(c.id.?, .TERM);
        const term = try c.wait(io);
        self.child = null;
        try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, term);
    }

    fn kill9(self: *ManagedServe) !void {
        const c = &(self.child orelse return);
        try std.posix.kill(c.id.?, .KILL);
        _ = try c.wait(io);
        self.child = null;
    }
};

fn makeRequestId(seq: u64, out: *[32]u8) void {
    _ = std.fmt.bufPrint(out, "{x:0>32}", .{seq}) catch unreachable;
}

fn sendCommand(conn: *rural.client_session.Persistent, op: []const u8, req_id: u64, epoch: u64, head: u64, args_json: []const u8) !u64 {
    var id_hex: [32]u8 = undefined;
    makeRequestId(req_id, &id_hex);
    const body = try std.fmt.allocPrint(a,
        \\{{"protocol":"rural.prototype/2","receipt_epoch":"{d}","request_id":"{s}","branch_id":"1","expected_head":"{d}","operation":"{s}","arguments":{s}}}
    , .{ epoch, &id_hex, head, op, args_json });
    defer a.free(body);
    var resp = try conn.send(a, .command, body, 10_000);
    defer resp.deinit();
    if (!resp.ok) return error.CommandRejected;
    const receipt = resp.parsed.value.object.get("receipt") orelse return error.MissingReceipt;
    const committed = receipt.object.get("committed_head") orelse return error.MissingCommittedHead;
    return try std.fmt.parseInt(u64, committed.string, 10);
}

fn sendGet(conn: *rural.client_session.Persistent, req_id: u64, doc_id: []const u8) !?struct { seq: i64, tag: []u8 } {
    var id_hex: [32]u8 = undefined;
    makeRequestId(req_id, &id_hex);
    const body = try std.fmt.allocPrint(a,
        \\{{"protocol":"rural.prototype/2","request_id":"{s}","branch_id":"1","operation":"get","arguments":{{"collection":"soak","id":"{s}"}}}}
    , .{ &id_hex, doc_id });
    defer a.free(body);
    var resp = try conn.send(a, .query, body, 10_000);
    defer resp.deinit();
    if (!resp.ok) return error.QueryRejected;
    const result = resp.parsed.value.object.get("result") orelse return error.MissingResult;
    if (result == .null) return null;
    const doc_body = result.object.get("body") orelse return error.MissingBody;
    const seq_val = doc_body.object.get("seq") orelse return error.MissingSeq;
    const tag_val = doc_body.object.get("tag") orelse return error.MissingTag;
    const seq_parsed: i64 = switch (seq_val) {
        .integer => |n| n,
        .number_string => |s| try std.fmt.parseInt(i64, s, 10),
        else => return error.InvalidSeqField,
    };
    return .{ .seq = seq_parsed, .tag = try a.dupe(u8, tag_val.string) };
}

fn elapsedUs(start: Timestamp) u64 {
    const ns = start.durationTo(Timestamp.now(io, .awake)).raw.nanoseconds;
    return @intCast(@divTrunc(@max(ns, 0), 1000));
}

fn runSoak(config: SoakConfig) !SoakReport {
    var managed = try ManagedServe.init("soak-store");
    defer managed.deinit();

    const fixed_port = try reserveLoopbackPort();
    var session = try managed.start(fixed_port, null);
    var conn = try session.connect(a, io, 10_000);
    defer conn.close();

    const epoch = try session.currentReceiptEpoch(a, io);
    var req_seq: u64 = 1;
    var head = try sendCommand(&conn, "define_schema", req_seq, epoch, 0, "{\"collection\":\"soak\",\"schema\":{\"format\":\"3\",\"id\":\"soak\",\"version\":\"1\",\"fields\":[{\"name\":\"seq\",\"primitive\":\"integer\",\"required\":true},{\"name\":\"tag\",\"primitive\":\"string\",\"required\":true}]}}");
    req_seq += 1;

    var acked: std.ArrayList(AckedWrite) = .empty;
    defer {
        for (acked.items) |item| {
            a.free(item.id);
            a.free(item.tag);
        }
        acked.deinit(a);
    }
    var write_latencies: std.ArrayList(u64) = .empty;
    defer write_latencies.deinit(a);
    var read_latencies: std.ArrayList(u64) = .empty;
    defer read_latencies.deinit(a);
    var errors: usize = 0;
    var peak_rss_kb: u64 = readRssKb(managed.child.?.id.?);
    var write_seq: u64 = 1;

    const write_interval_us: u64 = if (config.writes_per_sec > 0) 1_000_000 / config.writes_per_sec else 0;
    const read_interval_us: u64 = if (config.reads_per_sec > 0) 1_000_000 / config.reads_per_sec else 0;

    // Phase 1: pre-kill sustained writes & reads.
    var phase_start = Timestamp.now(io, .awake);
    var next_write_us: u64 = 0;
    var next_read_us: u64 = 0;
    while (elapsedUs(phase_start) < config.pre_kill_ms * 1000) {
        const now_us = elapsedUs(phase_start);
        if (write_interval_us > 0 and now_us >= next_write_us) {
            const doc_id = try std.fmt.allocPrint(a, "k-{d:0>6}", .{write_seq});
            const tag = try std.fmt.allocPrint(a, "t-{d}", .{write_seq});
            const args = try std.fmt.allocPrint(a, "{{\"collection\":\"soak\",\"id\":\"{s}\",\"body\":{{\"seq\":{d},\"tag\":\"{s}\"}}}}", .{ doc_id, write_seq, tag });
            defer a.free(args);
            const t0 = Timestamp.now(io, .awake);
            if (sendCommand(&conn, "create", req_seq, epoch, head, args)) |new_head| {
                try write_latencies.append(a, elapsedUs(t0));
                head = new_head;
                try acked.append(a, .{ .id = doc_id, .seq = write_seq, .tag = tag });
                write_seq += 1;
            } else |_| {
                a.free(doc_id);
                a.free(tag);
                errors += 1;
            }
            req_seq += 1;
            next_write_us += write_interval_us;
        } else if (read_interval_us > 0 and now_us >= next_read_us and acked.items.len > 0) {
            const target = acked.items[acked.items.len - 1];
            const t0 = Timestamp.now(io, .awake);
            if (sendGet(&conn, req_seq, target.id)) |maybe_doc| {
                try read_latencies.append(a, elapsedUs(t0));
                if (maybe_doc) |doc| {
                    a.free(doc.tag);
                } else {
                    errors += 1;
                }
            } else |_| {
                errors += 1;
            }
            req_seq += 1;
            next_read_us += read_interval_us;
        } else {
            try std.Io.sleep(io, .fromMilliseconds(1), .awake);
        }
        const rss = readRssKb(managed.child.?.id.?);
        if (rss > peak_rss_kb) peak_rss_kb = rss;
    }

    // Abrupt SIGKILL + restart on the same port and profile directory.
    conn.close();
    try managed.kill9();
    session = try managed.start(fixed_port, null);
    conn = try session.connect(a, io, 10_000);
    const restarted_epoch = try session.currentReceiptEpoch(a, io);
    var status_resp = try session.sendBounded(a, io, .status, "{}", 5000, 8192);
    defer status_resp.deinit();
    const head_str = status_resp.parsed.value.object.get("result").?.object.get("main_head").?.string;
    head = try std.fmt.parseInt(u64, head_str, 10);

    // Check every acknowledged write survived SIGKILL.
    var lost_writes: usize = 0;
    for (acked.items) |expected| {
        const t0 = Timestamp.now(io, .awake);
        const maybe_doc = sendGet(&conn, req_seq, expected.id) catch {
            errors += 1;
            lost_writes += 1;
            req_seq += 1;
            continue;
        };
        try read_latencies.append(a, elapsedUs(t0));
        req_seq += 1;
        if (maybe_doc) |doc| {
            defer a.free(doc.tag);
            if (doc.seq != @as(i64, @intCast(expected.seq)) or !std.mem.eql(u8, doc.tag, expected.tag)) {
                lost_writes += 1;
            }
        } else {
            lost_writes += 1;
        }
    }

    // Phase 2: post-restart sustained writes & reads.
    phase_start = Timestamp.now(io, .awake);
    next_write_us = 0;
    next_read_us = 0;
    while (elapsedUs(phase_start) < config.post_kill_ms * 1000) {
        const now_us = elapsedUs(phase_start);
        if (write_interval_us > 0 and now_us >= next_write_us) {
            const doc_id = try std.fmt.allocPrint(a, "k-{d:0>6}", .{write_seq});
            const tag = try std.fmt.allocPrint(a, "t-{d}", .{write_seq});
            const args = try std.fmt.allocPrint(a, "{{\"collection\":\"soak\",\"id\":\"{s}\",\"body\":{{\"seq\":{d},\"tag\":\"{s}\"}}}}", .{ doc_id, write_seq, tag });
            defer a.free(args);
            const t0 = Timestamp.now(io, .awake);
            if (sendCommand(&conn, "create", req_seq, restarted_epoch, head, args)) |new_head| {
                try write_latencies.append(a, elapsedUs(t0));
                head = new_head;
                try acked.append(a, .{ .id = doc_id, .seq = write_seq, .tag = tag });
                write_seq += 1;
            } else |_| {
                a.free(doc_id);
                a.free(tag);
                errors += 1;
            }
            req_seq += 1;
            next_write_us += write_interval_us;
        } else if (read_interval_us > 0 and now_us >= next_read_us and acked.items.len > 0) {
            const target = acked.items[acked.items.len - 1];
            const t0 = Timestamp.now(io, .awake);
            if (sendGet(&conn, req_seq, target.id)) |maybe_doc| {
                try read_latencies.append(a, elapsedUs(t0));
                if (maybe_doc) |doc| {
                    a.free(doc.tag);
                } else {
                    errors += 1;
                }
            } else |_| {
                errors += 1;
            }
            req_seq += 1;
            next_read_us += read_interval_us;
        } else {
            try std.Io.sleep(io, .fromMilliseconds(1), .awake);
        }
        const rss = readRssKb(managed.child.?.id.?);
        if (rss > peak_rss_kb) peak_rss_kb = rss;
    }

    conn.close();
    try managed.stopTerm();

    return .{
        .writes_acked = acked.items.len,
        .reads_ok = read_latencies.items.len,
        .errors = errors,
        .peak_rss_kb = peak_rss_kb,
        .write_latency = summarizeLatencies(write_latencies.items),
        .read_latency = summarizeLatencies(read_latencies.items),
        .lost_writes = lost_writes,
    };
}

test "serve --port binds fixed loopback port and refuses non-loopback" {
    var managed = try ManagedServe.init("port-flag-store");
    defer managed.deinit();
    const port = try reserveLoopbackPort();
    const session = try managed.start(port, null);
    try testing.expectEqual(port, session.descriptor.endpoint_port);
    try testing.expect(session.descriptor.ready);
    const epoch = try session.currentReceiptEpoch(a, io);
    try testing.expect(epoch > 0);
    try managed.stopTerm();

    // Non-loopback bind must be refused with nonzero exit and no runtime.json.
    for ([_][]const []const u8{
        &.{ executable, "serve", managed.parent_rel_path, "bad-bind", "--bind", "0.0.0.0" },
        &.{ executable, "serve", managed.parent_rel_path, "bad-host-port", "--port", "0.0.0.0:8080" },
    }) |argv| {
        var child = try std.process.spawn(io, .{
            .argv = argv,
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .ignore,
        });
        const term = try child.wait(io);
        switch (term) {
            .exited => |code| try testing.expect(code != 0),
            else => return error.UnexpectedChildTermination,
        }
    }
}

test "serve emits sd_notify READY=1 and runtime descriptor ready=true" {
    if (comptime builtin.os.tag != .linux) return;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(dir_path);
    const sock_path = try std.fmt.allocPrint(a, "{s}/notify.sock", .{dir_path});
    defer a.free(sock_path);

    var addr: std.posix.sockaddr.un = .{ .path = [_]u8{0} ** 108 };
    if (sock_path.len >= addr.path.len) return error.NameTooLong;
    @memcpy(addr.path[0..sock_path.len], sock_path);
    const addr_len: std.posix.socklen_t = @intCast(@offsetOf(std.posix.sockaddr.un, "path") + sock_path.len + 1);
    const srv_res = std.posix.system.socket(std.posix.AF.UNIX, std.posix.SOCK.DGRAM | std.posix.SOCK.CLOEXEC, 0);
    try testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(srv_res));
    const srv_fd: std.posix.fd_t = @intCast(srv_res);
    defer _ = std.posix.system.close(srv_fd);
    try testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(std.posix.system.bind(srv_fd, @ptrCast(&addr), addr_len)));

    var env_map = std.process.Environ.Map.init(a);
    defer env_map.deinit();
    try env_map.put("NOTIFY_SOCKET", sock_path);

    var managed = try ManagedServe.init("notify-store");
    defer managed.deinit();
    const session = try managed.start(0, &env_map);
    try testing.expect(session.descriptor.ready);

    var buf: [64]u8 = undefined;
    const recv_res = std.posix.system.recvfrom(srv_fd, &buf, buf.len, 0, null, null);
    try testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(recv_res));
    const n: usize = @intCast(recv_res);
    try testing.expectEqualStrings("READY=1", buf[0..n]);
    try managed.stopTerm();

    // Unready descriptor must be refused by Session.load.
    try managed.tmp.dir.writeFile(io, .{
        .sub_path = "unready.json",
        .data = "unused",
    });
    var unready_dir = try managed.tmp.dir.createDirPathOpen(io, "unready-profile", .{});
    defer unready_dir.close(io);
    try rural.service_profile.publishCredentials(io, unready_dir, .{ .session_id = .{1} ** 16, .token = .{2} ** 32 });
    try rural.service_profile.publishDescriptor(a, io, unready_dir, 9000, .{3} ** 16, .{1} ** 16, false);
    const unready_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/unready-profile", .{managed.tmp.sub_path});
    defer a.free(unready_path);
    try testing.expectError(error.ServiceNotReady, Session.load(a, io, unready_path));
}

test "service soak records metrics and loses zero acknowledged writes across kill -9" {
    const report = try runSoak(.{
        .writes_per_sec = 20,
        .reads_per_sec = 50,
        .pre_kill_ms = 1000,
        .post_kill_ms = 500,
    });
    try testing.expect(report.writes_acked >= 15);
    try testing.expect(report.reads_ok >= 20);
    try testing.expectEqual(@as(usize, 0), report.errors);
    try testing.expectEqual(@as(usize, 0), report.lost_writes);
    try testing.expect(report.write_latency.p95_us >= report.write_latency.p50_us);
    try testing.expect(report.read_latency.p95_us >= report.read_latency.p50_us);
    if (comptime builtin.os.tag == .linux) {
        try testing.expect(report.peak_rss_kb > 0);
    }
}

test "service-soak.sh --kill-every runs repeated kill -9 cycles with zero lost acked writes" {
    if (comptime builtin.os.tag != .linux) return;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.parent_dir.realPathFileAlloc(io, &tmp.sub_path, a);
    defer a.free(dir_path);
    const work = try std.fmt.allocPrint(a, "{s}/work", .{dir_path});
    defer a.free(work);
    const out = try std.fmt.allocPrint(a, "{s}/report.json", .{dir_path});
    defer a.free(out);

    var child = try std.process.spawn(io, .{
        .argv = &.{
            "bash",        "scripts/service-soak.sh",
            "--binary",    executable,
            "--duration",  "14",
            "--kill-every", "4",
            "--writes-per-sec", "20",
            "--reads-per-sec",  "50",
            "--sample-interval", "2",
            "--work-dir",  work,
            "--out",       out,
        },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    const term = try child.wait(io);
    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, term);

    const raw = try tmp.dir.readFileAlloc(io, "report.json", a, .limited(1 << 20));
    defer a.free(raw);
    var parsed = try std.json.parseFromSlice(Value, a, raw, .{});
    defer parsed.deinit();
    const obj = parsed.value.object;
    try testing.expectEqual(@as(i64, 3), obj.get("kill_cycle_count").?.integer);
    try testing.expectEqual(@as(i64, 0), obj.get("lost_after_kill").?.integer);
    try testing.expectEqual(@as(i64, 0), obj.get("lost_final").?.integer);
    const cycles = obj.get("kill_cycles").?.array.items;
    try testing.expectEqual(@as(usize, 3), cycles.len);
    for (cycles) |c| {
        try testing.expectEqual(@as(i64, 0), c.object.get("lost_acked_writes").?.integer);
        try testing.expect(c.object.get("verified").?.integer > 0);
    }
}
