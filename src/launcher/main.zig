//! Explicit-profile POSIX launcher; only directly spawned children are owned.
const std = @import("std");
const Session = @import("../client/session.zig").Session;
const client = @import("../client/client.zig");
const wire = @import("../product/wire.zig");
const backup = @import("../storage/backup.zig");
const Io = std.Io;
var stopping: std.atomic.Value(bool) = .init(false);
fn stop(_: std.posix.SIG) callconv(.c) void {
    stopping.store(true, .release);
}

/// No pipes or progress handles: one caller alone signals and reaps this PID.
/// Child.wait cancellation discards the handle; use nonblocking POSIX reap instead.
pub const OwnedChild = struct {
    child: std.process.Child,
    term: ?std.process.Child.Term = null,

    pub fn spawn(io: Io, argv: []const []const u8) !OwnedChild {
        return .{ .child = try std.process.spawn(io, .{ .argv = argv, .stdin = .ignore, .stdout = .ignore, .stderr = .inherit }) };
    }
    pub fn poll(self: *OwnedChild) !bool {
        if (self.child.id == null) return true;
        var status: c_int = undefined;
        const result = std.posix.system.waitpid(self.child.id.?, &status, std.posix.W.NOHANG);
        switch (std.posix.errno(result)) {
            .SUCCESS => {},
            .INTR => return false,
            else => return error.ChildWaitFailed,
        }
        if (result == 0) return false;
        const bits: u32 = @bitCast(status);
        self.term = if (std.posix.W.IFEXITED(bits)) .{ .exited = std.posix.W.EXITSTATUS(bits) } else if (std.posix.W.IFSIGNALED(bits)) .{ .signal = std.posix.W.TERMSIG(bits) } else .{ .unknown = bits };
        self.child.id = null;
        return true;
    }
    pub fn shutdown(self: *OwnedChild, io: Io, grace_ms: u32) void {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        if (self.poll() catch false) return;
        if (self.child.id) |pid| std.posix.kill(pid, .TERM) catch {};
        const deadline = Io.Clock.Timestamp.fromNow(io, .{ .raw = .fromMilliseconds(grace_ms), .clock = .awake });
        while (!(self.poll() catch false) and remaining(io, deadline) > 0) Io.sleep(io, .fromMilliseconds(10), .awake) catch {};
        if (self.child.id) |pid| {
            std.posix.kill(pid, .KILL) catch {};
            // No other waiter can reap or recycle this child identity.
            _ = self.child.wait(io) catch {};
        }
    }
};
fn remaining(io: Io, deadline: Io.Clock.Timestamp) i64 {
    return Io.Clock.Timestamp.now(io, .awake).durationTo(deadline).raw.toMilliseconds();
}

pub fn validateStatus(response: *const client.Response, store: [16]u8, session: [16]u8) !void {
    if (!response.ok) return error.ServiceRejected;
    const result = response.parsed.value.object.get("result") orelse return error.InvalidStatus;
    if (result != .object) return error.InvalidStatus;
    const s = result.object.get("store_id") orelse return error.InvalidStatus;
    const token = result.object.get("session_id") orelse return error.InvalidStatus;
    if (s != .string or token != .string) return error.InvalidStatus;
    if (!std.mem.eql(u8, &try wire.parseRequestId(s.string), &store) or !std.mem.eql(u8, &try wire.parseRequestId(token.string), &session)) return error.RuntimeIdentityMismatch;
}

pub fn isUnavailable(err: anyerror) bool {
    return err == error.ConnectionRefused or err == error.DeadlineExceeded or err == error.ConnectionResetByPeer or err == error.ConnectionTimedOut;
}
pub fn loadSession(a: std.mem.Allocator, io: Io, directory: []const u8) !?Session {
    const dir = Io.Dir.cwd().openDir(io, directory, .{ .follow_symlinks = false }) catch |err| {
        if (err == error.FileNotFound) return null;
        return err;
    };
    defer dir.close(io);
    const stat = try dir.stat(io);
    if (stat.kind != .directory or stat.permissions.toMode() & 0o077 != 0) return error.UnsafeProfileDirectory;
    const descriptor = dir.statFile(io, "runtime.json", .{ .follow_symlinks = false }) catch |err| {
        if (err == error.FileNotFound) return null;
        return err;
    };
    try backup.validateFileStat(descriptor);
    const token = dir.statFile(io, "runtime-owner-token", .{ .follow_symlinks = false }) catch return error.InvalidCredential;
    try backup.validateFileStat(token);
    return try Session.load(a, io, directory);
}

fn probe(a: std.mem.Allocator, io: Io, directory: []const u8, expected: ?[16]u8, timeout_ms: u32) ![16]u8 {
    const session = (try loadSession(a, io, directory)) orelse return error.FileNotFound;
    if (expected) |store| if (!std.mem.eql(u8, &store, &session.descriptor.store_id)) return error.RuntimeIdentityMismatch;
    var response = try session.sendBounded(a, io, .status, "{}", timeout_ms, 64 * 1024);
    defer response.deinit();
    try validateStatus(&response, session.descriptor.store_id, session.descriptor.session_id);
    return session.descriptor.store_id;
}

pub fn main(init: std.process.Init) !void {
    const a = init.arena.allocator();
    const args = try init.minimal.args.toSlice(a);
    if (args.len != 3) return error.ExpectedParentAndProfile;
    try backup.validateLeafName(args[2]);
    const parent = try Io.Dir.cwd().openDir(init.io, args[1], .{ .follow_symlinks = false });
    defer parent.close(init.io);
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const canonical = try a.dupe(u8, buffer[0..try parent.realPath(init.io, &buffer)]);
    const directory = try std.fs.path.join(a, &.{ canonical, args[2] });
    const executable_dir = try std.process.executableDirPathAlloc(init.io, a);
    const rural = try std.fs.path.join(a, &.{ executable_dir, "rural" });
    const visual = try std.fs.path.join(a, &.{ executable_dir, "rural-visual" });
    stopping.store(false, .release);
    const action: std.posix.Sigaction = .{ .handler = .{ .handler = stop }, .mask = std.posix.sigemptyset(), .flags = 0 };
    var old_int: std.posix.Sigaction = undefined;
    var old_term: std.posix.Sigaction = undefined;
    std.posix.sigaction(.INT, &action, &old_int);
    defer std.posix.sigaction(.INT, &old_int, null);
    std.posix.sigaction(.TERM, &action, &old_term);
    defer std.posix.sigaction(.TERM, &old_term, null);
    var service: ?OwnedChild = null;
    defer if (service) |*child| child.shutdown(init.io, 5000);
    var expected: ?[16]u8 = null;
    // Existing profiles with absent runtime files can be ordinary offline stores;
    // present malformed credentials/descriptors are never treated as unavailable.
    if (try loadSession(init.gpa, init.io, directory)) |session| expected = session.descriptor.store_id;
    const ready = if (probe(init.gpa, init.io, directory, expected, 500)) |_| true else |err| blk: {
        if (err != error.FileNotFound and !isUnavailable(err)) return err;
        break :blk false;
    };
    if (!ready) {
        if (stopping.load(.acquire)) return error.Interrupted;
        service = try OwnedChild.spawn(init.io, &.{ rural, "serve", canonical, args[2] });
        const deadline = Io.Clock.Timestamp.fromNow(init.io, .{ .raw = .fromSeconds(10), .clock = .awake });
        while (true) {
            if (stopping.load(.acquire)) return error.Interrupted;
            if (try service.?.poll()) return error.ServiceStartupFailed;
            const left = remaining(init.io, deadline);
            if (left <= 0) return error.ServiceStartupTimeout;
            if (probe(init.gpa, init.io, directory, expected, @intCast(@min(left, 250)))) |_| break else |err| {
                if (err != error.FileNotFound and !isUnavailable(err)) return err;
            }
            try Io.sleep(init.io, .fromMilliseconds(@intCast(@min(25, @max(1, remaining(init.io, deadline))))), .awake);
        }
    }
    if (stopping.load(.acquire)) return error.Interrupted;
    var native = try OwnedChild.spawn(init.io, &.{ visual, "--connect", directory });
    defer native.shutdown(init.io, 5000);
    while (!try native.poll()) {
        if (stopping.load(.acquire)) return error.Interrupted;
        // Service loss does not trigger an implicit replacement; the native
        // client retains its disconnected view and durable pending intent.
        if (service) |*child| _ = try child.poll();
        try Io.sleep(init.io, .fromMilliseconds(25), .awake);
    }
    if (native.term.? != .exited or native.term.?.exited != 0) return error.NativeClientFailed;
}
