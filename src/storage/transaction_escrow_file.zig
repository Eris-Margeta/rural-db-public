//! The trusted supervisor holds the unlinked descriptor and its independently
//! retained stamp across worker restarts. Keep both in custody continuously:
//! once the last descriptor is lost, the filesystem can reuse the inode.
//! The caller supplies an exclusively controlled private directory on a local
//! filesystem. The trusted write callback borrows the read-write handle for
//! positional I/O and must leave no writable descriptor, mapping, or outstanding I/O.
//! There must be no ambient writers, including privileged ones, and the caller
//! must keep descriptors open and stable during each operation. The stamp
//! binds file metadata. The caller separately verifies every byte against
//! authentic transaction data before using the recovered contents.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const posix = std.posix;
const linux = std.os.linux;

pub const Stamp = [128]u8;

pub const File = struct {
    file: Io.File,
    stamp: Stamp,

    pub fn check(self: *const File, io: Io) !void {
        _ = io;
        _ = try validate(self.file.handle, self.stamp);
    }

    pub fn close(self: *const File, io: Io) void {
        self.file.close(io);
    }
};

const escrow_mode = posix.S.IFREG | 0o400;

/// The returned file owns the only descriptor created here that survives the
/// call. The private directory and callback context remain caller-owned.
pub fn create(io: Io, private: Io.Dir, ctx: anytype, comptime write: anytype) !File {
    const opened = blk: {
        const scratch = try createScratch(io, private);
        defer scratch.file.close(io);
        var named = true;
        errdefer if (named) unlink(private, &scratch.name) catch {};

        // Detach the empty file first. A crash at any subsequent step
        // cannot strand a named copy of a partial or complete checkpoint.
        const created = try metadata(scratch.file.handle);
        if (created.mode & posix.S.IFMT != posix.S.IFREG or created.links != 1 or created.size != 0)
            return error.InvalidEscrowFile;
        const reader = try open(private, &scratch.name, .{ .CLOEXEC = true, .NOFOLLOW = true });
        errdefer reader.close(io);
        const linked = try metadata(reader.handle);
        if (linked.links != 1 or !created.sameContentsMetadata(linked)) return error.InvalidEscrowFile;
        try unlink(private, &scratch.name);
        named = false;
        if ((try metadata(reader.handle)).links != 0) return error.InvalidEscrowFile;
        try write(ctx, scratch.file);
        try scratch.file.setPermissions(io, .fromMode(0o400));
        try scratch.file.sync(io);
        const written = try metadata(scratch.file.handle);
        if (!written.inCustody()) return error.InvalidEscrowFile;
        break :blk .{ .reader = reader, .written = written };
    };
    errdefer opened.reader.close(io);

    // Unlink changes ctime. Record the custody stamp after unlink and after
    // closing the writer, retaining the already checked inode identity.
    _ = try readOnlyFlags(opened.reader.handle);
    const held = try metadata(opened.reader.handle);
    if (!held.inCustody() or !opened.written.sameContentsMetadata(held))
        return error.InvalidEscrowFile;
    return .{ .file = opened.reader, .stamp = held.encode() };
}

/// Duplicate first, then verify the private close-on-exec copy. The inherited
/// descriptor remains caller-owned and its flags are untouched on every path.
pub fn adopt(io: Io, inherited: Io.File, trusted: Stamp) !File {
    const fd = try fcntl(inherited.handle, posix.F.DUPFD_CLOEXEC, 0);
    var file: Io.File = .{ .handle = fd, .flags = .{ .nonblocking = false } };
    errdefer file.close(io);
    const flags = try validate(fd, trusted);
    file.flags.nonblocking = flags.NONBLOCK;
    return .{ .file = file, .stamp = trusted };
}

fn validate(fd: Io.File.Handle, trusted: Stamp) !posix.O {
    const flags = try readOnlyFlags(fd);
    const held = try metadata(fd);
    if (!held.inCustody()) return error.InvalidEscrowFile;
    if (!std.mem.eql(u8, &held.encode(), &trusted)) return error.EscrowStampMismatch;
    return flags;
}

fn readOnlyFlags(fd: Io.File.Handle) !posix.O {
    const flags: posix.O = @bitCast(try fcntl(fd, posix.F.GETFL, 0));
    if (flags.ACCMODE != .RDONLY) return error.InvalidEscrowFile;
    if (comptime builtin.os.tag == .linux) {
        if (flags.PATH) return error.InvalidEscrowFile;
    } else if (flags.EVTONLY) return error.InvalidEscrowFile;
    return flags;
}

fn fcntl(fd: Io.File.Handle, command: c_int, arg: c_int) !c_int {
    while (true) {
        const result = if (comptime builtin.os.tag == .linux and !builtin.link_libc)
            linux.fcntl(fd, command, @intCast(arg))
        else
            std.c.fcntl(fd, command, arg);
        switch (posix.errno(result)) {
            .SUCCESS => return @intCast(result),
            .INTR => continue,
            .BADF => return error.InvalidEscrowFile,
            else => return error.EscrowDescriptorFailed,
        }
    }
}

const prefix = ".transaction-escrow-";
const Scratch = struct { file: Io.File, name: [prefix.len + 32:0]u8 };

fn createScratch(io: Io, private: Io.Dir) !Scratch {
    for (0..8) |_| {
        var random: [16]u8 = undefined;
        try io.randomSecure(&random);
        const name = prefix.* ++ std.fmt.bytesToHex(random, .lower) ++ [0:0]u8{};
        const flags: posix.O = .{ .ACCMODE = .RDWR, .CREAT = true, .EXCL = true, .NOFOLLOW = true, .CLOEXEC = true };
        const file = open(private, &name, flags) catch |err| switch (err) {
            error.PathAlreadyExists => continue,
            else => return err,
        };
        return .{ .file = file, .name = name };
    }
    return error.TemporaryNameUnavailable;
}

fn open(dir: Io.Dir, name: [*:0]const u8, flags: posix.O) !Io.File {
    while (true) {
        const result = if (comptime builtin.os.tag == .linux and !builtin.link_libc)
            linux.openat(dir.handle, name, flags, 0o600)
        else
            std.c.openat(dir.handle, name, flags, @as(c_int, 0o600));
        switch (posix.errno(result)) {
            .SUCCESS => return .{ .handle = @intCast(result), .flags = .{ .nonblocking = flags.NONBLOCK } },
            .INTR => continue,
            .EXIST => return error.PathAlreadyExists,
            else => return error.EscrowOpenFailed,
        }
    }
}

fn unlink(dir: Io.Dir, name: [*:0]const u8) !void {
    // Cleanup must still run if the write callback or sync was canceled.
    while (true) switch (posix.errno(posix.system.unlinkat(dir.handle, name, 0))) {
        .SUCCESS => return,
        .INTR => continue,
        else => return error.EscrowUnlinkFailed,
    };
}

const Metadata = struct {
    device: u64,
    inode: u64,
    size: u64,
    mode: u64,
    links: u64,
    mtime_ns: i128,
    ctime_ns: i128,

    fn inCustody(self: Metadata) bool {
        return self.mode == escrow_mode and self.links == 0;
    }

    // chmod and unlink can legitimately change ctime and the link count.
    fn sameContentsMetadata(self: Metadata, other: Metadata) bool {
        return self.device == other.device and self.inode == other.inode and
            self.size == other.size and self.mtime_ns == other.mtime_ns;
    }

    fn encode(self: Metadata) Stamp {
        var stamp: Stamp = @splat(0);
        stamp[0..8].* = "RESCROW1".*;
        std.mem.writeInt(u64, stamp[8..16], self.device, .little);
        std.mem.writeInt(u64, stamp[16..24], self.inode, .little);
        std.mem.writeInt(u64, stamp[24..32], self.size, .little);
        std.mem.writeInt(u64, stamp[32..40], self.mode, .little);
        std.mem.writeInt(u64, stamp[40..48], self.links, .little);
        std.mem.writeInt(i128, stamp[48..64], self.mtime_ns, .little);
        std.mem.writeInt(i128, stamp[64..80], self.ctime_ns, .little);
        return stamp;
    }
};

fn metadata(fd: Io.File.Handle) !Metadata {
    if (comptime builtin.os.tag == .linux) {
        const want: linux.STATX = .{ .TYPE = true, .MODE = true, .NLINK = true, .MTIME = true, .CTIME = true, .INO = true, .SIZE = true };
        var stat: linux.Statx = undefined;
        if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, want, &stat)) != .SUCCESS)
            return error.EscrowStatFailed;
        const want_bits: u32 = @bitCast(want);
        if (@as(u32, @bitCast(stat.mask)) & want_bits != want_bits) return error.EscrowStatFailed;
        return .{
            .device = (@as(u64, stat.dev_major) << 32) | stat.dev_minor,
            .inode = stat.ino,
            .size = stat.size,
            .mode = stat.mode,
            .links = stat.nlink,
            .mtime_ns = toNanoseconds(stat.mtime),
            .ctime_ns = toNanoseconds(stat.ctime),
        };
    } else {
        var stat: std.c.Stat = undefined;
        if (std.c.fstat(fd, &stat) != 0 or stat.size < 0) return error.EscrowStatFailed;
        return .{
            .device = @as(u32, @bitCast(stat.dev)),
            .inode = stat.ino,
            .size = @intCast(stat.size),
            .mode = stat.mode,
            .links = stat.nlink,
            .mtime_ns = toNanoseconds(stat.mtime()),
            .ctime_ns = toNanoseconds(stat.ctime()),
        };
    }
}

fn toNanoseconds(ts: anytype) i128 {
    return @as(i128, ts.sec) * std.time.ns_per_s + ts.nsec;
}

fn writeTestBytes(io: Io, file: Io.File) !void {
    try file.writePositionalAll(io, "escrow data", 0);
    var bytes: [11]u8 = undefined;
    try std.testing.expectEqual(bytes.len, try file.readPositionalAll(io, &bytes, 0));
    try std.testing.expectEqualStrings("escrow data", &bytes);
}

test "transaction escrow file owns an unlinked read-only descriptor across adoption" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const restarted = blk: {
        const escrow = try create(io, tmp.dir, io, writeTestBytes);
        defer escrow.close(io);
        var iter = tmp.dir.iterate();
        try std.testing.expect((try iter.next(io)) == null);
        try std.testing.expectEqual(@as(c_int, posix.FD_CLOEXEC), try fcntl(escrow.file.handle, posix.F.GETFD, 0));
        const trusted = escrow.stamp;
        {
            const adopted = try adopt(io, escrow.file, trusted);
            defer adopted.close(io);
            try std.testing.expect(adopted.file.handle != escrow.file.handle);
            try std.testing.expectEqual(@as(c_int, posix.FD_CLOEXEC), try fcntl(adopted.file.handle, posix.F.GETFD, 0));
            try std.testing.expectEqual(@as(c_int, posix.FD_CLOEXEC), try fcntl(escrow.file.handle, posix.F.GETFD, 0));
        }
        try escrow.check(io);
        break :blk try adopt(io, escrow.file, trusted);
    };
    defer restarted.close(io);
    var bytes: [11]u8 = undefined;
    try std.testing.expectEqual(bytes.len, try restarted.file.readPositionalAll(io, &bytes, 0));
    try std.testing.expectEqualStrings("escrow data", &bytes);
    try restarted.check(io);
}

test "transaction escrow file rejects hard-link aliases and writable descriptors" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const writer = try open(tmp.dir, "sample", .{ .CREAT = true, .ACCMODE = .RDWR, .EXCL = true });
    defer writer.close(io);
    try writeTestBytes(io, writer);
    try writer.setPermissions(io, .fromMode(0o400));
    const reader = try open(tmp.dir, "sample", .{ .NOFOLLOW = true });
    defer reader.close(io);
    try std.testing.expectEqual(posix.E.SUCCESS, posix.errno(posix.system.linkat(tmp.dir.handle, "sample", tmp.dir.handle, "alias", 0)));
    const linked = try metadata(reader.handle);
    try std.testing.expectEqual(@as(u64, 2), linked.links);
    try std.testing.expectError(error.InvalidEscrowFile, adopt(io, reader, linked.encode()));
    try unlink(tmp.dir, "sample");
    const aliased = try metadata(reader.handle);
    try std.testing.expectEqual(@as(u64, 1), aliased.links);
    try std.testing.expectError(error.InvalidEscrowFile, adopt(io, reader, aliased.encode()));
    try unlink(tmp.dir, "alias");
    const held = try metadata(reader.handle);
    try std.testing.expect(held.inCustody());
    try std.testing.expectError(error.InvalidEscrowFile, adopt(io, writer, held.encode()));
    const adopted = try adopt(io, reader, held.encode());
    defer adopted.close(io);
    try std.testing.expectEqual(@as(c_int, 0), try fcntl(reader.handle, posix.F.GETFD, 0));
    try std.testing.expectEqual(@as(c_int, posix.FD_CLOEXEC), try fcntl(adopted.file.handle, posix.F.GETFD, 0));
}

test "transaction escrow file rejects descriptor substitution or loss" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const original = try create(io, tmp.dir, io, writeTestBytes);
    defer original.close(io);
    const other = try create(io, tmp.dir, io, writeTestBytes);
    defer other.close(io);
    try std.testing.expectError(error.EscrowStampMismatch, adopt(io, other.file, original.stamp));
    const substituted: File = .{ .file = other.file, .stamp = original.stamp };
    try std.testing.expectError(error.EscrowStampMismatch, substituted.check(io));
    const lost = try adopt(io, original.file, original.stamp);
    lost.close(io);
    try std.testing.expectError(error.InvalidEscrowFile, lost.check(io));
    try std.testing.expectError(error.InvalidEscrowFile, adopt(io, lost.file, lost.stamp));
    try original.check(io);
    try other.check(io);
}

test "transaction escrow file rejects mtime and ctime changes" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const writer = try open(tmp.dir, "sample", .{ .CREAT = true, .ACCMODE = .RDWR, .EXCL = true });
    defer writer.close(io);
    try writer.setPermissions(io, .fromMode(0o400));
    const reader = try open(tmp.dir, "sample", .{ .NOFOLLOW = true });
    defer reader.close(io);
    try unlink(tmp.dir, "sample");
    const before = try metadata(reader.handle);
    const escrow: File = .{ .file = reader, .stamp = before.encode() };
    try escrow.check(io);

    // Deliberately retain a writer in this test to exercise the metadata check.
    const times: [2]posix.timespec = .{ .{ .sec = 100, .nsec = 0 }, .{ .sec = 200, .nsec = 0 } };
    try std.testing.expectEqual(posix.E.SUCCESS, posix.errno(posix.system.futimens(writer.handle, &times)));
    const modified = try metadata(reader.handle);
    try std.testing.expect(before.mtime_ns != modified.mtime_ns);
    try std.testing.expectError(error.EscrowStampMismatch, escrow.check(io));
    var changed = modified;
    changed.mtime_ns = before.mtime_ns;
    const mtime_only: File = .{ .file = reader, .stamp = changed.encode() };
    try std.testing.expectError(error.EscrowStampMismatch, mtime_only.check(io));

    // A mode change followed by restoration leaves ctime as the only altered
    // field. Give filesystems with coarse timestamps a turn of their clock.
    const ctime_only: File = .{ .file = reader, .stamp = modified.encode() };
    const restored = blk: for (0..3) |attempt| {
        try io.sleep(.fromMilliseconds(if (attempt == 0) 5 else 550), .awake);
        try writer.setPermissions(io, .fromMode(0o600));
        try writer.setPermissions(io, .fromMode(0o400));
        const current = try metadata(reader.handle);
        if (modified.ctime_ns != current.ctime_ns) break :blk current;
    } else return error.TestUnexpectedResult;
    changed = restored;
    changed.ctime_ns = modified.ctime_ns;
    try std.testing.expectEqualDeep(modified, changed);
    try std.testing.expectError(error.EscrowStampMismatch, ctime_only.check(io));
}

test "transaction escrow file removes scratch when the writer fails" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    const Fail = struct {
        fn write(ctx: Io, file: Io.File) !void {
            try std.testing.expectEqual(0, (try file.stat(ctx)).nlink);
            try writeTestBytes(ctx, file);
            return error.Canceled;
        }
    };
    try std.testing.expectError(error.Canceled, create(io, tmp.dir, io, Fail.write));
    var iter = tmp.dir.iterate();
    try std.testing.expect((try iter.next(io)) == null);
}
