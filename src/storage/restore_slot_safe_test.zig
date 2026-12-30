//! the destroyed-pair recovery `restoreSlot` never leaves the store
//! without its commit slot. The replacement is written under a temp name, synced, renamed over
//! the slot name and the directory synced; a slot name is never unlinked before its replacement
//! is in place. Every step is cut by a real SIGKILL (forked child) and failed by an injected I/O
//! error through the existing FaultIo seam (`Recovery2.fault` -> `restoreSlotFault`). After each
//! cut or error: the slot is the old bytes or the complete new slot (never absent, never partial),
//! a fresh recovery opens the store with exactly one valid COMMIT slot, and fsck is clean.
//! Linux-only (fork + SIGKILL process cuts, like every R-12 crash test).
const std = @import("std");
const builtin = @import("builtin");
const f = @import("grove_format.zig");
const receipts = @import("receipt_log.zig");
const commit = @import("grove_commit.zig").Codec(f);
const fsck = @import("grove_fsck.zig");
const probe = @import("substrate_probe.zig");
const S = receipts.Format2(f);
const D = receipts.Recovery2(f);
const t = std.testing;
const a = t.allocator;
const io = t.io;
const Io = std.Io;

const identity: f.Format = .{ .store_id = @splat(1), .node = "local" };
const at = "2026-12-05T00:00:00Z";
const old_a = "torn";
const old_b = "destroyed";
/// The restore temp name (grove_commit `restore_temp`); a crash leftover is a `.tmp` orphan to fsck.
const temp_name = "log/local/COMMIT.restore.tmp";

/// The restore steps, in order, as the FaultIo seam sees them (removal of the superseded
/// invalid sibling + its directory sync, then temp write, temp sync, rename, directory sync).
const restore_steps = [_]f.FaultPoint{ .roll_remove, .roll_directory_sync, .metadata_write, .metadata_sync, .metadata_rename, .publication_sync };

fn writeFile(dir: Io.Dir, name: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, name, .{});
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
    try file.sync(io);
}

fn exists(dir: Io.Dir, path: []const u8) !bool {
    _ = dir.statFile(io, path, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    return true;
}

fn stamp() ![]u8 {
    return probe.encode(a, .{ .facts = .{ .fs = "vfat" } });
}

/// A best-effort format-2 store with three local receipts and a checkpoint, then both
/// COMMIT slots destroyed: only the frames can rebuild the commit (restoreSlot's path).
fn seed(dir: Io.Dir, config: S.Config) !void {
    const marker = try f.encodeFormat(a, identity);
    defer a.free(marker);
    try writeFile(dir, "FORMAT", marker);
    try dir.createDirPath(io, "log/local");
    try writeFile(dir, "log/heads.bin", &f.legacyRefusalSentinel());
    const first = try f.encodeCommitSlot(a, .{ .store_id = identity.store_id, .node = identity.node, .generation = 1, .head = .{}, .index = .{} });
    defer a.free(first);
    try writeFile(dir, "log/local/COMMIT.A", first);
    {
        var log = try S.open(a, io, dir, identity, config);
        defer log.close();
        for (0..3) |_| receipts.freeReceipt(a, try log.append("local", "t", at, "{}"));
        try log.checkpoint();
    }
    try writeFile(dir, "log/local/COMMIT.A", old_a);
    try writeFile(dir, "log/local/COMMIT.B", old_b);
    try t.expectError(error.Corrupt, S.open(a, io, dir, identity, config));
}

/// The writer fence the recovery driver requires; fsck refuses a store whose LOCK is held.
const Fence = struct {
    file: ?Io.File,
    fn take(dir: Io.Dir) !Fence {
        const file = try dir.createFile(io, "LOCK", .{ .truncate = false });
        errdefer file.close(io);
        if (!try file.tryLock(io, .exclusive)) return error.LockUnavailable;
        return .{ .file = file };
    }
    fn release(self: *Fence) void {
        if (self.file) |file| file.close(io);
        self.file = null;
    }
};

const Confirm = struct {
    fn record(ctx: *anyopaque, expected: f.Format, observed: [2]?[32]u8, candidate: f.Commit) !void {
        const called: *bool = @ptrCast(@alignCast(ctx));
        try f.requireIdentity(candidate.store_id, candidate.node, expected);
        // At least the replaced slot was observed (the sibling may be gone after a cut).
        if (observed[0] == null and observed[1] == null) return error.Corrupt;
        called.* = true;
    }
};

/// Fault visits are counted only between the repair directory sync that precedes
/// restoreSlotFault and the next recovery cut: that window is the restore.
const Injector = struct {
    armed: bool = false,
    seen: usize = 0,
    trace: [32]f.FaultPoint = undefined,
    target: ?usize = null,
    action: f.FaultAction = .proceed,
    fired: bool = false,

    fn step(ctx: *anyopaque, s: D.Step) !void {
        const self: *Injector = @ptrCast(@alignCast(ctx));
        self.armed = s == .repair and s.repair == .repair_directory_sync and self.seen == 0;
    }
    fn fault(ctx: *anyopaque, point: f.FaultPoint, _: u64) f.FaultAction {
        const self: *Injector = @ptrCast(@alignCast(ctx));
        if (!self.armed) return .proceed;
        const index = self.seen;
        if (index < self.trace.len) self.trace[index] = point;
        self.seen += 1;
        if (self.target != null and self.target.? == index) {
            self.fired = true;
            return self.action;
        }
        return .proceed;
    }
};

fn driver(dir: Io.Dir, run_a: std.mem.Allocator, run_io: Io, config: S.Config, confirmed: *bool) D {
    return .{ .a = run_a, .io = run_io, .store = dir, .expected = identity, .config = config, .fence = .writer_and_txlog_held, .rebuild_confirmation = .{ .context = confirmed, .record = Confirm.record } };
}

/// Recovery with the injector attached to the driver's FaultIo state.
fn recoverWith(dir: Io.Dir, run_a: std.mem.Allocator, run_io: Io, config: S.Config, injector: *Injector) !void {
    var confirmed = false;
    var d = driver(dir, run_a, run_io, config, &confirmed);
    d.hook = .{ .context = injector, .visit = Injector.step };
    const hook = f.FaultHook{ .context = injector, .visit = Injector.fault };
    d.fault.attach(f, &hook);
    var log = try d.recoverAndOpen();
    log.close();
}

fn newSlot(config: S.Config) ![]u8 {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var held = try Fence.take(tmp.dir);
    defer held.release();
    try seed(tmp.dir, config);
    var injector = Injector{};
    try recoverWith(tmp.dir, a, io, config, &injector);
    var buffer: [256]u8 = undefined;
    return a.dupe(u8, try tmp.dir.readFile(io, "log/local/COMMIT.A", &buffer));
}

/// The cut state itself: the replaced slot name holds the old bytes or the complete new
/// slot; never absent, never empty or partial. The sibling is old or gone.
fn expectNeverMissing(dir: Io.Dir, replacement: []const u8) !void {
    var buffer: [256]u8 = undefined;
    const slot = dir.readFile(io, "log/local/COMMIT.A", &buffer) catch |err| {
        std.debug.print("COMMIT.A missing after cut: {s}\n", .{@errorName(err)});
        return err;
    };
    if (!std.mem.eql(u8, slot, old_a) and !std.mem.eql(u8, slot, replacement)) {
        std.debug.print("COMMIT.A neither old nor new after cut: {d} bytes\n", .{slot.len});
        return error.TestUnexpectedResult;
    }
    if (std.mem.eql(u8, slot, replacement)) try t.expect(!try exists(dir, temp_name));
}

/// After a fresh recovery: the receipts are intact, exactly one valid COMMIT slot, no
/// temp file left, and fsck reports a clean store.
fn expectRecovered(dir: Io.Dir, config: S.Config, replacement: []const u8, held: *Fence) !void {
    var confirmed = false;
    var d = driver(dir, a, io, config, &confirmed);
    {
        var log = try d.recoverAndOpen();
        defer log.close();
        try t.expectEqual(@as(u64, 3), try log.head("local"));
    }
    var valid: usize = 0;
    for (commit.slots) |name| {
        var path: [32]u8 = undefined;
        const full = try std.fmt.bufPrint(&path, "log/local/{s}", .{name});
        if (!try exists(dir, full)) continue;
        var buffer: [256]u8 = undefined;
        const bytes = try dir.readFile(io, full, &buffer);
        try t.expectEqualSlices(u8, replacement, bytes);
        const value = try f.decodeCommitSlot(a, bytes);
        value.deinit(a);
        valid += 1;
    }
    try t.expectEqual(@as(usize, 1), valid);
    try t.expect(!try exists(dir, temp_name));
    held.release();
    var report = try fsck.Codec(f).check(a, io, dir, .{});
    defer report.deinit();
    for (report.findings.items) |finding| std.debug.print("fsck {s} {s} {s}\n", .{ @tagName(finding.category), finding.path, finding.invariant });
    try t.expectEqual(fsck.Verdict.clean, report.verdict);
}

fn crashAt(dir: Io.Dir, config: S.Config, index: usize) !void {
    const linux = std.os.linux;
    const pid = linux.fork();
    try t.expectEqual(.SUCCESS, std.posix.errno(pid));
    if (pid == 0) {
        var threaded: Io.Threaded = .init_single_threaded;
        var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        var injector = Injector{ .target = index, .action = .crash };
        recoverWith(dir, arena.allocator(), threaded.io(), config, &injector) catch linux.exit_group(91);
        linux.exit_group(92); // the cut was never reached
    }
    var status: u32 = 0;
    while (true) {
        const waited = linux.waitpid(@intCast(pid), &status, 0);
        if (std.posix.errno(waited) == .INTR) continue;
        try t.expectEqual(pid, waited);
        break;
    }
    if (!linux.W.IFSIGNALED(status)) std.debug.print("restore cut {d} ({s}) not reached: exit {d}\n", .{ index, @tagName(restore_steps[index]), linux.W.EXITSTATUS(status) });
    try t.expect(linux.W.IFSIGNALED(status));
    try t.expectEqual(linux.SIG.KILL, linux.W.TERMSIG(status));
}

fn errorFor(action: f.FaultAction) anyerror {
    return switch (action) {
        .no_space => error.NoSpaceLeft,
        .short_write, .sync_failure => error.InputOutput,
        .rename_failure => error.AccessDenied,
        else => @panic("not an I/O error action"),
    };
}

test "restoreSlot safe: restore steps run temp write, sync, rename, directory sync after the invalid sibling removal" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const config = S.Config{ .probe_stamp = try stamp() };
    defer a.free(config.probe_stamp.?);
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var held = try Fence.take(tmp.dir);
    defer held.release();
    try seed(tmp.dir, config);
    var injector = Injector{};
    try recoverWith(tmp.dir, a, io, config, &injector);
    try t.expect(injector.seen >= restore_steps.len);
    try t.expectEqualSlices(f.FaultPoint, &restore_steps, injector.trace[0..restore_steps.len]);
    const replacement = try newSlot(config);
    defer a.free(replacement);
    try expectRecovered(tmp.dir, config, replacement, &held);
}

test "restoreSlot safe: a process crash at every restore step leaves the old or the new slot, never none" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const config = S.Config{ .probe_stamp = try stamp() };
    defer a.free(config.probe_stamp.?);
    const replacement = try newSlot(config);
    defer a.free(replacement);
    var cuts: usize = 0;
    for (restore_steps, 0..) |point, index| {
        errdefer std.debug.print("restoreSlot crash cut {d} ({s})\n", .{ index, @tagName(point) });
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        var held = try Fence.take(tmp.dir);
        defer held.release();
        try seed(tmp.dir, config);
        try crashAt(tmp.dir, config, index);
        try expectNeverMissing(tmp.dir, replacement);
        try expectRecovered(tmp.dir, config, replacement, &held);
        cuts += 1;
    }
    try t.expectEqual(restore_steps.len, cuts);
    std.debug.print("restoreSlot safe: {d} crash cuts, slot never missing, one valid slot after recovery, fsck clean\n", .{cuts});
}

test "restoreSlot safe: an I/O error at every restore step is returned and the store recovers" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const config = S.Config{ .probe_stamp = try stamp() };
    defer a.free(config.probe_stamp.?);
    const replacement = try newSlot(config);
    defer a.free(replacement);
    const Case = struct { index: usize, action: f.FaultAction };
    const cases = [_]Case{
        .{ .index = 0, .action = .no_space },
        .{ .index = 1, .action = .sync_failure },
        .{ .index = 2, .action = .no_space },
        .{ .index = 2, .action = .short_write },
        .{ .index = 3, .action = .sync_failure },
        .{ .index = 4, .action = .rename_failure },
        .{ .index = 5, .action = .sync_failure },
    };
    for (cases) |case| {
        errdefer std.debug.print("restoreSlot error {s} at {d} ({s})\n", .{ @tagName(case.action), case.index, @tagName(restore_steps[case.index]) });
        var tmp = t.tmpDir(.{});
        defer tmp.cleanup();
        var held = try Fence.take(tmp.dir);
        defer held.release();
        try seed(tmp.dir, config);
        var injector = Injector{ .target = case.index, .action = case.action };
        try t.expectError(errorFor(case.action), recoverWith(tmp.dir, a, io, config, &injector));
        try t.expect(injector.fired);
        try expectNeverMissing(tmp.dir, replacement);
        try expectRecovered(tmp.dir, config, replacement, &held);
    }
    std.debug.print("restoreSlot safe: {d} injected I/O errors returned, slot never missing, store recovers clean\n", .{cases.len});
}
