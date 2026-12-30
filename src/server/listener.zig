//! Same-user local endpoint for a process that already owns the store lock.
//! Listener lifetime must end before the exclusive writer is released.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const net = Io.net;
const addr_name = "private-address";
const max_path = 103;
const server_name = "rural-server";
const sub_name = ".embedder";
pub const max_clients = 128;
pub const Identity = struct { device: u64, inode: u64 };

const Stat = if (builtin.os.tag == .linux) std.os.linux.Statx else std.c.Stat;
fn stat(dir: Io.Dir) !Stat {
    var info: Stat = undefined;
    if (comptime builtin.os.tag == .linux) {
        const linux = std.os.linux;
        const status = linux.statx(dir.handle, "", linux.AT.EMPTY_PATH, .{ .MODE = true, .UID = true, .INO = true }, &info);
        if (linux.errno(status) != .SUCCESS or !info.mask.MODE or !info.mask.UID or !info.mask.INO) return error.StatFailed;
    } else if (std.c.fstat(dir.handle, &info) != 0) return error.StatFailed;
    return info;
}

pub fn identity(dir: Io.Dir) !Identity {
    const s = try stat(dir);
    if (comptime builtin.os.tag == .linux) {
        // Pack Linux's split device numbers using the userspace dev_t layout.
        const major: u64 = s.dev_major;
        const minor: u64 = s.dev_minor;
        const dev = (minor & 0xff) | ((major & 0xfff) << 8) | ((minor & 0xffffff00) << 12) | ((major & 0xfffff000) << 32);
        return .{ .device = dev, .inode = s.ino };
    }
    return .{ .device = @as(u32, @bitCast(s.dev)), .inode = s.ino };
}

extern "c" fn getpeereid(fd: c_int, uid: *std.c.uid_t, gid: *std.c.gid_t) c_int;
pub fn authenticate(stream: net.Stream) !void {
    try authenticateOwner(stream, std.c.geteuid());
}

fn authenticateOwner(stream: net.Stream, expected: std.c.uid_t) !void {
    const fd = stream.socket.handle;
    const uid = switch (builtin.os.tag) {
        .linux => blk: {
            const Credentials = extern struct { pid: i32, uid: u32, gid: u32 };
            var credentials: Credentials = undefined;
            var len: std.c.socklen_t = @sizeOf(Credentials);
            if (std.c.getsockopt(fd, std.c.SOL.SOCKET, std.os.linux.SO.PEERCRED, &credentials, &len) != 0 or len != @sizeOf(Credentials))
                return error.PeerRefused;
            break :blk credentials.uid;
        },
        .macos, .freebsd, .openbsd, .netbsd, .dragonfly => blk: {
            var uid: std.c.uid_t = undefined;
            var gid: std.c.gid_t = undefined;
            if (getpeereid(fd, &uid, &gid) != 0) return error.PeerRefused;
            break :blk uid;
        },
        else => return error.PeerRefused,
    };
    if (uid != expected) return error.PeerRefused;
    if (comptime builtin.os.tag == .macos) {
        // A disconnected client must not terminate the owning process.
        const one: c_int = 1;
        if (std.c.setsockopt(fd, std.c.SOL.SOCKET, std.c.SO.NOSIGPIPE, &one, @sizeOf(c_int)) != 0)
            return error.SocketOptionFailed;
    }
}

fn sync(io: Io, dir: Io.Dir) !void {
    const f = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer f.close(io);
    try f.sync(io);
}

fn safeDir(io: Io, parent: Io.Dir, leaf: []const u8, create: bool) !Io.Dir {
    if (create) {
        parent.createDir(io, leaf, .fromMode(0o700)) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => return err,
        };
        try sync(io, parent);
    }
    const dir = parent.openDir(io, leaf, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.SymLinkLoop, error.NotDir => return error.SocketFolderUnsafe,
        else => return err,
    };
    errdefer dir.close(io);
    const s = try stat(dir);
    if (s.uid != std.c.geteuid() or s.mode & 0o7777 != 0o700) return error.SocketFolderUnsafe;
    return dir;
}

pub fn metadata(io: Io, store: Io.Dir, create: bool) !Io.Dir {
    const embedder = try safeDir(io, store, sub_name, create);
    defer embedder.close(io);
    return safeDir(io, embedder, server_name, create);
}

/// Use the configured runtime directory, or the prescribed /tmp fallback.
pub fn runtime(io: Io, xdg: ?[]const u8, create: bool) !Io.Dir {
    if (xdg) |path| {
        if (path.len == 0 or path[0] != '/' or std.mem.indexOfScalar(u8, path, 0) != null) return error.SocketFolderUnsafe;
        const parent = try Io.Dir.cwd().openDir(io, path, .{ .follow_symlinks = false });
        defer parent.close(io);
        return safeDir(io, parent, "rural", create);
    }
    var buf: [40]u8 = undefined;
    const name = try std.fmt.bufPrint(&buf, "rural-{d}", .{std.c.geteuid()});
    const tmp = try Io.Dir.cwd().openDir(io, "/tmp", .{});
    defer tmp.close(io);
    return safeDir(io, tmp, name, create);
}

fn socketLeaf(io: Io, folder: Io.Dir, raw: []const u8) ![]const u8 {
    var buf: [4096]u8 = undefined;
    const end = try folder.realPath(io, &buf);
    if (raw.len != end + 1 + 21 or !std.mem.eql(u8, raw[0..end], buf[0..end]) or raw[end] != '/') return error.SocketFolderUnsafe;
    const name = raw[end + 1 ..];
    for (name[0..16]) |v| if (!(std.ascii.isDigit(v) or (v >= 'a' and v <= 'f'))) return error.SocketFolderUnsafe;
    if (!std.mem.eql(u8, name[16..], ".sock")) return error.SocketFolderUnsafe;
    return name;
}

fn readAddress(io: Io, dir: Io.Dir, buf: *[max_path + 1]u8) ![]const u8 {
    const st = try dir.statFile(io, addr_name, .{ .follow_symlinks = false });
    if (st.kind != .file or st.nlink != 1 or st.size > max_path or st.size == 0) return error.SocketFolderUnsafe;
    const f = try dir.openFile(io, addr_name, .{ .follow_symlinks = false });
    defer f.close(io);
    const n = try f.readPositionalAll(io, buf, 0);
    if (n != st.size) return error.SocketFolderUnsafe;
    return buf[0..n];
}

fn removeStale(io: Io, dir: Io.Dir, folder: Io.Dir) !void {
    var buf: [max_path + 1]u8 = undefined;
    const old = readAddress(io, dir, &buf) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    const leaf = socketLeaf(io, folder, old) catch |err| switch (err) {
        error.SocketFolderUnsafe => return,
        else => return err,
    };
    const st = folder.statFile(io, leaf, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    if (st.kind != .unix_domain_socket or st.nlink != 1) return error.SocketFolderUnsafe;
    // A copied directory can point at another live owner's socket. Do not
    // unlink it. Only a refused connection establishes a stale local name.
    // Io.UnixAddress does not distinguish ECONNREFUSED from other failures.
    // Probe nonblocking so an unrelated full listener cannot stall startup.
    var address = std.mem.zeroes(std.posix.sockaddr.un);
    address.family = std.posix.AF.UNIX;
    @memcpy(address.path[0..old.len], old);
    const fd = std.c.socket(std.posix.AF.UNIX, std.posix.SOCK.STREAM, 0);
    if (fd < 0) return error.ProbeFailed;
    defer _ = std.c.close(fd);
    const flags: c_int = @bitCast(std.posix.O{ .NONBLOCK = true });
    if (std.c.fcntl(fd, std.posix.F.SETFL, flags) < 0) return error.ProbeFailed;
    const len: std.c.socklen_t = @intCast(@offsetOf(std.posix.sockaddr.un, "path") + old.len + 1);
    const rc = std.c.connect(fd, @ptrCast(&address), len);
    if (std.c.errno(rc) == .CONNREFUSED) try folder.deleteFile(io, leaf);
}

pub const Listener = struct {
    io: Io,
    server: net.Server,
    meta: Io.Dir,
    folder: Io.Dir,
    name: [21]u8,
    owner: Identity,

    /// The caller holds the nonblocking exclusive store lock, has completed
    /// recovery and has synced any client enrollment state before entry.
    pub fn bind(io: Io, store: Io.Dir, xdg: ?[]const u8) !Listener {
        const owner = try identity(store);
        const dir = try metadata(io, store, true);
        errdefer dir.close(io);
        const folder = try runtime(io, xdg, true);
        errdefer folder.close(io);
        var rnd: [8]u8 = undefined;
        try io.randomSecure(&rnd);
        const name = std.fmt.bytesToHex(rnd, .lower) ++ ".sock".*;
        var path: [4096]u8 = undefined;
        const end = try folder.realPath(io, &path);
        if (end + 1 + name.len > max_path) return error.SocketPathTooLong;
        path[end] = '/';
        path[end + 1 ..][0..name.len].* = name;
        const full = path[0 .. end + 1 + name.len];
        path[full.len] = 0;
        try removeStale(io, dir, folder);
        const address = try net.UnixAddress.init(full);
        var server = try address.listen(io, .{ .kernel_backlog = max_clients });
        errdefer server.deinit(io);
        errdefer folder.deleteFile(io, &name) catch {};
        if (std.c.chmod(path[0..full.len :0], 0o600) != 0) return error.SocketFolderUnsafe;
        var tmp = try dir.createFileAtomic(io, addr_name, .{ .replace = true, .permissions = .fromMode(0o600) });
        defer tmp.deinit(io);
        try tmp.file.writePositionalAll(io, full, 0);
        try tmp.file.sync(io);
        try tmp.replace(io);
        try sync(io, dir);
        return .{ .io = io, .server = server, .meta = dir, .folder = folder, .name = name, .owner = owner };
    }

    pub fn accept(self: *Listener) !net.Stream {
        const peer = try self.server.accept(self.io);
        errdefer peer.close(self.io);
        try authenticate(peer);
        return peer;
    }

    /// Withdraw discovery first. Existing accepted sockets are independent
    /// and may still need to flush a completed response.
    pub fn unpublish(self: *Listener) void {
        self.meta.deleteFile(self.io, addr_name) catch {};
        sync(self.io, self.meta) catch {};
    }

    pub fn close(self: *Listener) void {
        self.unpublish();
        self.server.deinit(self.io);
        self.folder.deleteFile(self.io, &self.name) catch {};
        self.folder.close(self.io);
        self.meta.close(self.io);
    }
};

pub fn connect(io: Io, store: Io.Dir, xdg: ?[]const u8) !net.Stream {
    const dir = try metadata(io, store, false);
    defer dir.close(io);
    const folder = try runtime(io, xdg, false);
    defer folder.close(io);
    var buf: [max_path + 1]u8 = undefined;
    const raw = try readAddress(io, dir, &buf);
    const leaf = try socketLeaf(io, folder, raw);
    const st = try folder.statFile(io, leaf, .{ .follow_symlinks = false });
    if (st.kind != .unix_domain_socket or st.nlink != 1 or @intFromEnum(st.permissions) & 0o777 != 0o600)
        return error.SocketFolderUnsafe;
    const address = try net.UnixAddress.init(raw);
    const stream = try address.connect(io);
    errdefer stream.close(io);
    try authenticate(stream);
    return stream;
}

test "transaction listener same-user round trip and removal" {
    const e = std.testing;
    const io = e.io;
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var root: [4096]u8 = undefined;
    const xdg = root[0..try tmp.dir.realPath(io, &root)];
    {
        var listener = try Listener.bind(io, tmp.dir, xdg);
        defer listener.close();
        try e.expectEqualDeep(try identity(tmp.dir), listener.owner);
        const client = try connect(io, tmp.dir, xdg);
        defer client.close(io);
        const peer = try listener.accept();
        defer peer.close(io);
        // Read actual kernel credentials in both directions. Simulate a
        // different expected owner without running a privileged fixture.
        const foreign = std.c.geteuid() ^ 1;
        try e.expectError(error.PeerRefused, authenticateOwner(peer, foreign));
        try e.expectError(error.PeerRefused, authenticateOwner(client, foreign));
        var out: [32]u8 = undefined;
        var writer = client.writer(io, &out);
        try writer.interface.writeAll("live");
        try writer.interface.flush();
        var buf: [16]u8 = undefined;
        var reader = peer.reader(io, &buf);
        try e.expectEqualStrings("live", try reader.interface.take(4));
    }
    try e.expectError(error.FileNotFound, connect(io, tmp.dir, xdg));
}

test "transaction listener refuses unsafe folder and forged stale address" {
    const e = std.testing;
    const io = e.io;
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var root: [4096]u8 = undefined;
    const xdg = root[0..try tmp.dir.realPath(io, &root)];
    try tmp.dir.createDir(io, "rural", .fromMode(0o700));
    const folder = try tmp.dir.openDir(io, "rural", .{});
    defer folder.close(io);
    try folder.setPermissions(io, .fromMode(0o755));
    try e.expectError(error.SocketFolderUnsafe, Listener.bind(io, tmp.dir, xdg));
    try folder.setPermissions(io, .fromMode(0o700));
    const victim = "0123456789abcdef.sock";
    try folder.writeFile(io, .{ .sub_path = victim, .data = "keep" });
    const dir = try metadata(io, tmp.dir, true);
    defer dir.close(io);
    var raw: [4096]u8 = undefined;
    const path = try std.fmt.bufPrint(&raw, "{s}/rural/" ++ victim, .{xdg});
    try dir.writeFile(io, .{ .sub_path = addr_name, .data = path });
    try e.expectError(error.SocketFolderUnsafe, Listener.bind(io, tmp.dir, xdg));
    try e.expectEqual(4, (try folder.statFile(io, victim, .{})).size);
}
