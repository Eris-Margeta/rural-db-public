//! Real I/O and process-failure qualification; never a power-loss claim.
const std = @import("std");
const s = @import("subject");
const f = @import("grove_format");
const t = std.testing;
const a = t.allocator;
const io = t.io;
const F = s.FaultIo(f);

const Schedule = struct {
    action: f.FaultAction = .proceed,
    point: f.FaultPoint = .frame_write,
    at: u64 = 1,
    seen: u64 = 0,
    fn visit(ctx: *anyopaque, point: f.FaultPoint, ordinal: u64) f.FaultAction {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        if (point != self.point) return .proceed;
        self.seen = ordinal;
        return if (ordinal == self.at) self.action else .proceed;
    }
    fn attach(self: *@This()) F {
        return .{ .hook = .{ .context = self, .visit = visit } };
    }
};

test "native error sets are exact and do not gain injected variants" {
    try t.expect(@typeInfo(@TypeOf(F.write)).@"fn".return_type.? == std.Io.File.WritePositionalError!void);
    try t.expect(@typeInfo(@TypeOf(F.sync)).@"fn".return_type.? == std.Io.File.SyncError!void);
    try t.expect(@typeInfo(@TypeOf(F.rename)).@"fn".return_type.? == std.Io.Dir.RenameError!void);
    try t.expect(@typeInfo(@TypeOf(F.alloc)).@"fn".return_type.? == std.mem.Allocator.Error![]u8);
}

test "short writes persist a strict prefix and ENOSPC does not report success" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(io, "data", .{ .read = true });
    defer file.close(io);
    var schedule = Schedule{ .action = .short_write };
    var adapter = schedule.attach();
    try t.expectError(error.InputOutput, adapter.write(io, file, .frame_write, "abcdefgh", 0));
    var bytes: [16]u8 = undefined;
    try t.expectEqual(@as(usize, 4), try file.readPositionalAll(io, &bytes, 0));
    try t.expectEqualStrings("abcd", bytes[0..4]);
    try adapter.write(io, file, .frame_write, "efgh", 4);
    try t.expectEqual(@as(u64, 2), schedule.seen);
    schedule = .{ .action = .no_space };
    adapter = schedule.attach();
    try t.expectError(error.NoSpaceLeft, adapter.write(io, file, .frame_write, "lost", 8));
    try t.expectEqual(@as(usize, 8), try file.readPositionalAll(io, &bytes, 0));
    try t.expectEqualStrings("abcdefgh", bytes[0..8]);
}

test "sync and rename failures retain actual files and can be retried" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(io, "private", .{});
    defer file.close(io);
    try file.writePositionalAll(io, "payload", 0);
    var schedule = Schedule{ .point = .file_sync, .action = .sync_failure };
    var adapter = schedule.attach();
    try t.expectError(error.InputOutput, adapter.sync(io, file, .file_sync));
    try adapter.sync(io, file, .file_sync);
    schedule = .{ .point = .metadata_rename, .action = .rename_failure };
    adapter = schedule.attach();
    try t.expectError(error.AccessDenied, adapter.rename(io, tmp.dir, "private", "published"));
    try t.expectError(error.FileNotFound, tmp.dir.openFile(io, "published", .{}));
    try adapter.rename(io, tmp.dir, "private", "published");
    const bytes = try tmp.dir.readFileAlloc(io, "published", a, .limited(100));
    defer a.free(bytes);
    try t.expectEqualStrings("payload", bytes);
    // A real OS error passes through unchanged when no action is injected.
    try t.expectError(error.FileNotFound, adapter.rename(io, tmp.dir, "missing", "published"));
}

test "allocation fault and per-point per-handle ordinals" {
    var schedule = Schedule{ .point = .reserve, .action = .out_of_memory, .at = 2 };
    var adapter = schedule.attach();
    const first = try adapter.alloc(a, 16);
    defer a.free(first);
    try t.expectError(error.OutOfMemory, adapter.alloc(a, 16));
    for (std.enums.values(f.FaultPoint)) |point| {
        if (point != .reserve) try t.expectEqual(f.FaultAction.proceed, adapter.visit(point));
    }
    try t.expectEqual(@as(u64, 2), adapter.ordinals[@intFromEnum(f.FaultPoint.reserve)]);
    var second = F{};
    for (std.enums.values(f.FaultPoint)) |point| {
        try t.expectEqual(f.FaultAction.proceed, second.visit(point));
        try t.expectEqual(@as(u64, 1), second.ordinals[@intFromEnum(point)]);
    }
}

test "real import cuts and early-ack and import-prefix negative controls" {
    try s.receipts.commitFaultIntegration(f);
}
test "real append cuts preserve predecessor and whole-operation outcomes" {
    try s.receipts.commitAppendFaultIntegration(f);
}
test "acknowledged final frame and historic corruption refuse without truncation" {
    try s.receipts.commitCorruptionIntegration(f);
    try s.receipts.reopenDamageIntegration(f);
}
test "real recovery cuts repeated failure and duplicate-audit negative control" {
    try s.receipts.recoveryFaultIntegration(f);
}
test "real slot short prefixes preserve CURRENT and reject CURRENT overwrite control" {
    try s.receipts.commitSlotIntegration(f);
}
/// Memory running out at any allocation of an import into a store with an acknowledged receipt: log/ keeps
/// every byte, the receipt stays, and the same store accepts the retry. The follower mark is written before the
/// import (docs/c-interface.md, "New in 1.8") and may therefore remain outside log/.
const ImportMemory = struct {
    const Log = s.receipts.Format2(f);
    const own = f.Format{ .store_id = .{1} ** 16, .node = "local" };
    var failures: usize = 0;
    fn import(memory: std.mem.Allocator, dir: std.Io.Dir, rs: []const s.receipts.Receipt) !void {
        var log = try Log.open(memory, io, dir, own, .{ .segment_bytes = 200, .suffix_receipts = 1 });
        defer log.close();
        try t.expectEqual(@as(u64, 4), try log.importSegment("local", rs));
        try t.expectEqual(@as(u64, 1), log.commit_replacements);
    }
    fn logBytes(dir: std.Io.Dir) ![]u8 {
        const root = try dir.openDir(io, "log", .{ .iterate = true });
        defer root.close(io);
        var walker = try root.walk(a);
        defer walker.deinit();
        var entries: std.ArrayList([]u8) = .empty;
        defer {
            for (entries.items) |entry| a.free(entry);
            entries.deinit(a);
        }
        while (try walker.next(io)) |entry| {
            const bytes = if (entry.kind == .file) try root.readFileAlloc(io, entry.path, a, .limited(1 << 20)) else try a.dupe(u8, "");
            defer a.free(bytes);
            const line = try std.fmt.allocPrint(a, "{s} {s} {x}\n", .{ entry.path, @tagName(entry.kind), bytes });
            errdefer a.free(line);
            try entries.append(a, line);
        }
        std.mem.sort([]u8, entries.items, {}, struct {
            fn less(_: void, x: []u8, y: []u8) bool {
                return std.mem.order(u8, x, y) == .lt;
            }
        }.less);
        return std.mem.concat(a, u8, entries.items);
    }
    fn run(memory: std.mem.Allocator) !void {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const path = buffer[0..try tmp.dir.realPath(io, &buffer)];
        try s.Process(f).run(path, "prepare", "import", null, 0);
        var rs: [3]s.receipts.Receipt = undefined;
        {
            var log = try Log.open(a, io, tmp.dir, own, .{});
            defer log.close();
            const first = try log.read(a, "local", 1, 1);
            defer s.receipts.freeReceipts(a, first);
            const at = "2026-10-30T00:00:00Z";
            var prev = first[0].hash;
            for (&rs, 2..) |*r, seq| {
                r.* = .{ .seq = seq, .prev = prev, .hash = try s.receipts.v1.chainHash(a, "local", seq, prev, "t", at, "{}"), .kind = "t", .at = at, .body = "{}" };
                prev = r.hash;
            }
        }
        const before = try logBytes(tmp.dir);
        defer a.free(before);
        import(memory, tmp.dir, &rs) catch |err| {
            try t.expectEqual(error.OutOfMemory, err);
            failures += 1;
            const after = try logBytes(tmp.dir);
            defer a.free(after);
            try t.expectEqualStrings(before, after);
            try import(a, tmp.dir, &rs);
            return err;
        };
    }
};
test "native publication ENOSPC sync failures and allocation cleanup" {
    try s.receipts.commitLimitFailureIntegration(f);
    ImportMemory.failures = 0;
    try t.checkAllAllocationFailures(a, ImportMemory.run, .{});
    try t.expect(ImportMemory.failures > 0);
    try s.receipts.recoveryAllocationIntegration(f);
}

test "attached engine hooks refuse real short writes sync rename and space failures" {
    var controls: usize = 0;
    for (attached) |case| {
        const cuts = try Cuts.trace(case.op);
        // RS-02: over a live journal a key change appends one record and renames nothing. Its renames are
        // cut below, in the fold that writes the base image.
        const renames = !std.mem.startsWith(u8, case.op, "cas");
        try t.expectEqual(renames, cuts.find(.metadata_rename, 1) != null);
        for ([_]f.FaultAction{ .short_write, .sync_failure, .rename_failure, .no_space }) |action| {
            if (action == .rename_failure and !renames) continue;
            errdefer std.debug.print("R12B_ATTACHED op={s} action={s}\n", .{ case.op, @tagName(action) });
            const point: f.FaultPoint = switch (action) {
                .sync_failure => case.sync_point,
                .rename_failure => .metadata_rename,
                else => case.write_point,
            };
            const cut = cuts.find(point, if (action == .rename_failure) 1 else case.nth) orelse return error.MissingFaultPoint;
            try refuse(case.op, action, cut);
            controls += 1;
        }
    }
    try t.expectEqual(@as(usize, 38), controls);
    for ([_]bool{ false, true }) |batch| for (1..3) |nth| {
        try refuseFold(batch, nth);
        controls += 1;
    };
    try t.expectEqual(@as(usize, 42), controls);
    std.debug.print("R12B_ATTACHED controls={d}/42; short_write/sync_failure/rename_failure/no_space; 10 real engine operations and 4 fold renames\n", .{controls});
}

const Attached = struct { op: []const u8, write_point: f.FaultPoint, sync_point: f.FaultPoint, nth: u64 = 1 };
const attached = [_]Attached{
    .{ .op = "append", .write_point = .frame_write, .sync_point = .metadata_sync },
    .{ .op = "import", .write_point = .page_write, .sync_point = .metadata_sync },
    .{ .op = "repair", .write_point = .settled_write, .sync_point = .settled_sync },
    .{ .op = "put", .write_point = .metadata_write, .sync_point = .file_sync },
    .{ .op = "sealed", .write_point = .metadata_write, .sync_point = .file_sync, .nth = 2 },
    .{ .op = "redact", .write_point = .metadata_write, .sync_point = .file_sync },
    .{ .op = "cas", .write_point = .metadata_write, .sync_point = .metadata_sync },
    .{ .op = "cas_all", .write_point = .metadata_write, .sync_point = .metadata_sync },
    .{ .op = "chunk", .write_point = .frame_write, .sync_point = .file_sync },
    .{ .op = "outboard", .write_point = .frame_write, .sync_point = .file_sync },
};
/// The child seam reports each fault point on stderr. `begin` sends that to a file for one call, so a cut is
/// chosen by its point and ordinal, and the refusal it reports can be read back.
const Capture = struct {
    file: std.Io.File,
    saved: i32,
    const sys = std.posix.system;
    fn begin(dir: std.Io.Dir) !Capture {
        const file = try dir.createFile(io, "events", .{ .read = true });
        errdefer file.close(io);
        const saved = signed(sys.dup(2));
        if (saved < 0) return error.CaptureFailed;
        if (signed(sys.dup2(file.handle, 2)) < 0) return error.CaptureFailed;
        return .{ .file = file, .saved = saved };
    }
    fn end(self: Capture, dir: std.Io.Dir) ![]u8 {
        const restored = signed(sys.dup2(self.saved, 2));
        _ = sys.close(self.saved);
        self.file.close(io);
        if (restored < 0) return error.CaptureFailed;
        return dir.readFileAlloc(io, "events", a, .limited(1 << 20));
    }
    fn signed(value: anytype) i32 {
        return if (@TypeOf(value) == usize) @truncate(@as(isize, @bitCast(value))) else value;
    }
};
/// Runs one real operation of the child seam in this process. `action` null = no cut.
fn child(path: []const u8, op: []const u8, action: ?f.FaultAction, cut: ?usize) !struct { events: []u8, failure: ?anyerror } {
    var side = t.tmpDir(.{});
    defer side.cleanup();
    var name: [32:0]u8 = undefined;
    const saved = t.environ;
    defer t.environ = saved;
    const entry = try std.fmt.bufPrintSentinel(&name, "R12_ACTION={s}", .{@tagName(action orelse .no_space)}, 0);
    const block = [_:null]?[*:0]const u8{entry.ptr};
    t.environ = .{ .block = .{ .slice = &block } };
    const capture = try Capture.begin(side.dir);
    var failure: ?anyerror = null;
    s.Process(f).run(path, "operate", op, cut, 0) catch |err| {
        failure = err;
    };
    return .{ .events = try capture.end(side.dir), .failure = failure };
}
const Cuts = struct {
    points: [512]?f.FaultPoint = @splat(null),
    ordinals: [512]u64 = @splat(0),
    fn trace(op: []const u8) !Cuts {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const path = buffer[0..try tmp.dir.realPath(io, &buffer)];
        try s.Process(f).run(path, "prepare", op, null, 0);
        const whole = try child(path, op, null, null);
        defer a.free(whole.events);
        if (whole.failure) |err| return err;
        var self: Cuts = .{};
        var lines = std.mem.tokenizeScalar(u8, whole.events, '\n');
        while (lines.next()) |line| {
            const prefix = "R12_EVENT ";
            if (!std.mem.startsWith(u8, line, prefix)) continue;
            const event = try std.json.parseFromSlice(struct { cut: usize, domain: []const u8, step: []const u8, ordinal: u64 }, a, line[prefix.len..], .{});
            defer event.deinit();
            if (!std.mem.eql(u8, event.value.domain, "io")) continue;
            if (event.value.cut >= self.points.len) return error.TraceTooLong;
            self.points[event.value.cut] = std.meta.stringToEnum(f.FaultPoint, event.value.step) orelse return error.UnknownFaultPoint;
            self.ordinals[event.value.cut] = event.value.ordinal;
        }
        return self;
    }
    fn find(self: *const Cuts, point: f.FaultPoint, ordinal: u64) ?usize {
        for (self.points, self.ordinals, 0..) |p, n, cut| if (p == point and n == ordinal) return cut;
        return null;
    }
};
/// The operation refuses the fault and the store reopens with nothing acknowledged lost.
fn refuse(op: []const u8, action: f.FaultAction, cut: usize) !void {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const path = buffer[0..try tmp.dir.realPath(io, &buffer)];
    try s.Process(f).run(path, "prepare", op, null, 0);
    const outcome = try child(path, op, action, cut);
    defer a.free(outcome.events);
    // An import publishes its follower mark first (docs/c-interface.md, "New in 1.8"): the first metadata sync and
    // rename belong to the mark. If the mark fails nothing is imported.
    const mark = std.mem.eql(u8, op, "import") and (action == .sync_failure or action == .rename_failure);
    if (mark) {
        try t.expectEqual(@as(?anyerror, error.FollowerMarkFailed), outcome.failure);
        try t.expect(!try s.receipts.followerMarked(io, tmp.dir, "local"));
        var log = try ImportMemory.Log.open(a, io, tmp.dir, ImportMemory.own, .{});
        defer log.close();
        try t.expectEqual(@as(u64, 1), try log.head("local"));
    } else {
        // `run` returns without an error only after the chosen fault fired and the operation refused it.
        try t.expectEqual(@as(?anyerror, null), outcome.failure);
        try t.expect(std.mem.indexOf(u8, outcome.events, "R12_REFUSAL ") != null);
        try t.expect(std.mem.indexOf(u8, outcome.events, "R12_ACK ") == null);
    }
    try s.Process(f).run(path, "verify", op, null, 1);
}
/// The first key change of a store writes the base image and starts the journal, each by a rename. A failed
/// rename refuses the change; a reopened store does not have it and accepts it again.
fn refuseFold(batch: bool, nth: u64) !void {
    errdefer std.debug.print("R12B_ATTACHED fold batch={} rename={d}\n", .{ batch, nth });
    const Log = ImportMemory.Log;
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const path = buffer[0..try tmp.dir.realPath(io, &buffer)];
    try s.Process(f).run(path, "prepare", "append", null, 0);
    const ops = [_]s.receipts.ReceiptLog.CasOp{
        .{ .key = "fold/a", .expected = null, .new = .{ 0x12, 0x20 } ++ .{7} ** 32 },
        .{ .key = "fold/b", .expected = null, .new = .{ 0x12, 0x20 } ++ .{8} ** 32 },
    };
    const used: usize = if (batch) 2 else 1;
    const change = struct {
        fn run(log: *Log, whole: bool, all: []const s.receipts.ReceiptLog.CasOp) !void {
            if (whole) {
                try t.expect(try log.casAll(all) == .swapped);
            } else try t.expect(try log.cas(all[0].key, null, all[0].new.?) == .swapped);
        }
    }.run;
    var schedule = Schedule{ .point = .metadata_rename, .action = .rename_failure, .at = nth };
    const hook = f.FaultHook{ .context = &schedule, .visit = Schedule.visit };
    {
        var log = try Log.open(a, io, tmp.dir, ImportMemory.own, .{});
        defer log.close();
        log.fault.attach(f, &hook);
        // The base rename decides whether the store has a new image, so its failure leaves the outcome open.
        try t.expectError(if (nth == 1) error.AppendOutcomeUnknown else error.AccessDenied, change(&log, batch, &ops));
        try t.expectEqual(nth, schedule.seen);
    }
    for (0..2) |round| {
        var log = try Log.open(a, io, tmp.dir, ImportMemory.own, .{});
        defer log.close();
        try t.expectEqual(@as(u64, 1), try log.head("local"));
        for (ops[0..used]) |op| try t.expectEqualDeep(if (round == 0) null else op.new, try log.getKey(op.key));
        if (round == 0) try change(&log, batch, &ops);
    }
}

// Compiled separately with --test-filter for the external supervisor. Ordinary
// test execution has no child mode, so it also exercises the complete success
// lifecycle for all operations using disposable stores.
test "R12 subprocess entry" {
    const P = s.Process(f);
    if (t.environ.getAlloc(a, "R12_STORE")) |path| {
        defer a.free(path);
        const mode = try t.environ.getAlloc(a, "R12_MODE");
        defer a.free(mode);
        const op = try t.environ.getAlloc(a, "R12_OPERATION");
        defer a.free(op);
        const cut_text = try t.environ.getAlloc(a, "R12_CUT");
        defer a.free(cut_text);
        const ack_text = try t.environ.getAlloc(a, "R12_ACKNOWLEDGED");
        defer a.free(ack_text);
        if (std.mem.endsWith(u8, op, "-best")) return s.ProcessMode(f, true).run(path, mode, op[0 .. op.len - 5], if (std.mem.eql(u8, cut_text, "none")) null else try std.fmt.parseInt(usize, cut_text, 10), try std.fmt.parseInt(u64, ack_text, 10));
        return P.run(path, mode, op, if (std.mem.eql(u8, cut_text, "none")) null else try std.fmt.parseInt(usize, cut_text, 10), try std.fmt.parseInt(u64, ack_text, 10));
    } else |_| {}
    for ([_][]const u8{ "append", "import", "repair", "repair_roll", "put", "sealed", "redact", "cas", "cas_all", "chunk", "outboard" }) |op| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        var path: [std.fs.max_path_bytes]u8 = undefined;
        const len = try tmp.dir.realPath(io, &path);
        try P.run(path[0..len], "prepare", op, null, 0);
        try P.run(path[0..len], "operate", op, null, 1);
        try P.run(path[0..len], "verify", op, null, if (std.mem.eql(u8, op, "import")) 4 else if (std.mem.eql(u8, op, "repair_roll")) 3 else 2);
    }
}

// The extra local kind-11 write and recovery's retained rebuild frame must
// use the same frozen hook as durable slots, pages, proofs and settlement.
test "best effort native lifecycle preserves complete next candidates" {
    const P = s.ProcessMode(f, true);
    for ([_][]const u8{ "append", "import", "repair", "repair_roll" }) |op| {
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        var path: [std.fs.max_path_bytes]u8 = undefined;
        const len = try tmp.dir.realPath(io, &path);
        try P.run(path[0..len], "prepare", op, null, 0);
        try P.run(path[0..len], "operate", op, null, 1);
        try P.run(path[0..len], "verify", op, null, if (std.mem.eql(u8, op, "import")) 4 else if (std.mem.eql(u8, op, "repair_roll")) 3 else 2);
    }
}

test "best effort torn audit trailers retry and forged candidates refuse" {
    try s.auditTrailerIntegration(f);
}

test "RK-03a arena group SIGKILL cuts at every group step on io_uring and sequential paths" {
    try s.groupCrashIntegration(f);
}
