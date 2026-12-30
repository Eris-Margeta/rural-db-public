//! Runtime descriptor validation. Persistence is performed by the process
//! owner; clients reject a mismatched store, stale session, or unready server before use.

const std = @import("std");
const builtin = @import("builtin");

pub const Descriptor = struct {
    endpoint_port: u16,
    store_id: [16]u8,
    session_id: [16]u8,
    owner_token_file: []const u8,
    ready: bool = true,

    pub fn validateFor(self: Descriptor, expected_store: [16]u8, expected_session: [16]u8) !void {
        if (self.endpoint_port == 0 or self.owner_token_file.len == 0) return error.InvalidDescriptor;
        if (!self.ready) return error.ServiceNotReady;
        if (!same(&self.store_id, &expected_store)) return error.WrongStore;
        if (!same(&self.session_id, &expected_session)) return error.StaleSession;
    }
};

/// Only explicit IPv4 loopback targets are permitted for the local service.
pub fn isLoopbackHost(host: []const u8) bool {
    return std.mem.eql(u8, host, "127.0.0.1") or std.mem.eql(u8, host, "localhost");
}

/// Sends a systemd-compatible readiness/status datagram when NOTIFY_SOCKET is set.
pub fn notifyState(socket_path: []const u8, state: []const u8) !void {
    return sendState(socket_path, state, 0);
}

/// The startup owner must not wait on a supervisor that stopped reading.
pub fn notifyStateNonblocking(socket_path: []const u8, state: []const u8) !void {
    const flags = if (comptime builtin.os.tag == .linux) std.posix.MSG.DONTWAIT else 0;
    return sendState(socket_path, state, flags);
}

fn sendState(socket_path: []const u8, state: []const u8, flags: u32) !void {
    if (comptime builtin.os.tag != .linux) return;
    if (socket_path.len == 0 or state.len == 0) return error.InvalidNotifySocket;
    if (socket_path[0] != '/' and socket_path[0] != '@') return error.InvalidNotifySocket;
    var addr: std.posix.sockaddr.un = .{ .path = [_]u8{0} ** 108 };
    const addr_len: std.posix.socklen_t = if (socket_path[0] == '@') blk: {
        if (socket_path.len > addr.path.len) return error.NameTooLong;
        addr.path[0] = 0;
        @memcpy(addr.path[1..socket_path.len], socket_path[1..]);
        break :blk @intCast(@offsetOf(std.posix.sockaddr.un, "path") + socket_path.len);
    } else blk: {
        if (socket_path.len >= addr.path.len) return error.NameTooLong;
        @memcpy(addr.path[0..socket_path.len], socket_path);
        addr.path[socket_path.len] = 0;
        break :blk @intCast(@offsetOf(std.posix.sockaddr.un, "path") + socket_path.len + 1);
    };
    const sock_res = std.posix.system.socket(std.posix.AF.UNIX, std.posix.SOCK.DGRAM | std.posix.SOCK.CLOEXEC, 0);
    if (std.posix.errno(sock_res) != .SUCCESS) return error.NotifySocketFailed;
    const fd: std.posix.fd_t = @intCast(sock_res);
    defer _ = std.posix.system.close(fd);
    const send_res = std.posix.system.sendto(fd, state.ptr, state.len, flags, @ptrCast(&addr), addr_len);
    if (std.posix.errno(send_res) != .SUCCESS) return error.NotifySendFailed;
    const sent: usize = @intCast(send_res);
    if (sent != state.len) return error.NotifyShortWrite;
}

fn same(a: *const [16]u8, b: *const [16]u8) bool {
    var different: u8 = 0;
    for (a, b) |left, right| different |= left ^ right;
    return different == 0;
}

test "descriptor rejects wrong store stale session and unready state" {
    const descriptor: Descriptor = .{ .endpoint_port = 9000, .store_id = .{1} ** 16, .session_id = .{2} ** 16, .owner_token_file = "runtime-owner-token" };
    try descriptor.validateFor(.{1} ** 16, .{2} ** 16);
    var unready = descriptor;
    unready.ready = false;
    try std.testing.expectError(error.ServiceNotReady, unready.validateFor(.{1} ** 16, .{2} ** 16));
    try std.testing.expectError(error.WrongStore, descriptor.validateFor(.{3} ** 16, .{2} ** 16));
    try std.testing.expectError(error.StaleSession, descriptor.validateFor(.{1} ** 16, .{4} ** 16));
}

test "isLoopbackHost accepts only loopback hosts" {
    try std.testing.expect(isLoopbackHost("127.0.0.1"));
    try std.testing.expect(isLoopbackHost("localhost"));
    try std.testing.expect(!isLoopbackHost("0.0.0.0"));
    try std.testing.expect(!isLoopbackHost("::"));
    try std.testing.expect(!isLoopbackHost("192.0.2.1"));
    try std.testing.expect(!isLoopbackHost("example.com"));
    try std.testing.expect(!isLoopbackHost(""));
}

test "notifyState delivers READY=1 over Unix datagram socket" {
    if (comptime builtin.os.tag != .linux) return;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try tmp.parent_dir.realPathFileAlloc(std.testing.io, &tmp.sub_path, std.testing.allocator);
    defer std.testing.allocator.free(dir_path);
    const sock_path = try std.fmt.allocPrint(std.testing.allocator, "{s}/notify.sock", .{dir_path});
    defer std.testing.allocator.free(sock_path);
    var addr: std.posix.sockaddr.un = .{ .path = [_]u8{0} ** 108 };
    if (sock_path.len >= addr.path.len) return error.NameTooLong;
    @memcpy(addr.path[0..sock_path.len], sock_path);
    const addr_len: std.posix.socklen_t = @intCast(@offsetOf(std.posix.sockaddr.un, "path") + sock_path.len + 1);
    const srv_res = std.posix.system.socket(std.posix.AF.UNIX, std.posix.SOCK.DGRAM | std.posix.SOCK.CLOEXEC, 0);
    try std.testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(srv_res));
    const srv_fd: std.posix.fd_t = @intCast(srv_res);
    defer _ = std.posix.system.close(srv_fd);
    try std.testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(std.posix.system.bind(srv_fd, @ptrCast(&addr), addr_len)));

    try notifyState(sock_path, "READY=1");

    var buf: [64]u8 = undefined;
    const recv_res = std.posix.system.recvfrom(srv_fd, &buf, buf.len, 0, null, null);
    try std.testing.expectEqual(std.posix.E.SUCCESS, std.posix.errno(recv_res));
    const n: usize = @intCast(recv_res);
    try std.testing.expectEqualStrings("READY=1", buf[0..n]);
    try std.testing.expectError(error.InvalidNotifySocket, notifyState("relative.sock", "READY=1"));
    try std.testing.expectError(error.InvalidNotifySocket, notifyState("", "READY=1"));
}
