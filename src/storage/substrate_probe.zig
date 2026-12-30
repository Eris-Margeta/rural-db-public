//! Chapter 04 §§1–4. No open integration or claim of power-loss verification.
//! Fs is injected: facts, begin/end, lockProbe, renameProbe, slotProbe,
//! directorySync, availability, reflinkProbe, timedSync. Each instance owns its
//! scratch namespace; timedSync writes bytes before timing ONLY fsync (ns).
const std = @import("std");
const linux = std.os.linux;
const builtin = @import("builtin");
const module = @This();
pub const receipt_kind = "probe@1";
pub const receipt_class: enum { law } = .law;

pub const Mode = enum {
    durable,
    best_effort,
    suspect,
    pub fn stamp(self: Mode) []const u8 {
        return switch (self) {
            .durable => "durable",
            .best_effort => "durable-best-effort",
            .suspect => "durable-suspect",
        };
    }
};
/// Read the mode from a previously verified probe@1 datum. The caller binds
/// the datum to its law receipt/shape; this helper performs no fresh probe and
/// never reclassifies historical evidence using today's device observations.
pub fn readStamp(datum: []const u8) error{Corrupt}!Mode {
    if (datum.len < 80) return error.Corrupt;
    const offset = std.mem.readInt(u32, datum[48..52], .little);
    const length = std.mem.readInt(u32, datum[52..56], .little);
    if (offset < 80 or offset > datum.len or length > datum.len - offset) return error.Corrupt;
    const stamp = datum[offset..][0..length];
    inline for (.{ Mode.durable, Mode.best_effort, Mode.suspect }) |mode| {
        if (std.mem.eql(u8, stamp, mode.stamp())) return mode;
    }
    return error.Corrupt;
}
pub const Sector = struct { logical: u64 = 0, physical: u64 = 0 };
pub const Media = enum { unknown, fixed, sd, usb, removable };
pub const Facts = struct {
    fs: []const u8,
    flags: u64 = 0,
    sector: Sector = .{}, // zero means OS could not report it; never guessed
    rotational: ?bool = null,
    media: Media = .unknown,
    free_bytes: u64 = 0,
    network: bool = false,
    pub fn readOnly(self: Facts) bool {
        return self.flags & 1 != 0;
    }
    /// The volatile fact: the filesystem keeps data only in memory (tmpfs,
    /// ramfs), so its contents are lost on reboot or power loss whatever
    /// fsync reports. Derived from the identified class; never encoded, so
    /// probe datums and stamps are unchanged.
    pub fn isVolatile(self: Facts) bool {
        return volatileName(self.fs);
    }
    /// Hot for memory-only filesystems (a SOFT landing at most), cold otherwise.
    pub fn tier(self: Facts) Tier {
        return if (self.isVolatile()) .hot else .cold;
    }
};
/// Storage tier of a filesystem class: hot = memory only, cold = persistent media.
pub const Tier = enum { hot, cold };
pub fn volatileName(fs: []const u8) bool {
    return std.mem.eql(u8, fs, "tmpfs") or std.mem.eql(u8, fs, "ramfs");
}
pub const Options = struct {
    write_cell: bool = true,
    /// The existing FORMAT/COMMIT verifier supplies this; probing never repairs.
    integrity: enum { new_store, verified, damaged },
};
pub const Refusal = error{ Corrupt, ReadOnlyMount, WriterConflict, NoPublicationPrimitive, NetworkLockFailed, NetworkSyncFailed };
pub const Evidence = struct {
    facts: Facts,
    rename_atomic: bool = false,
    slot_write: bool = false,
    dir_fsync: bool = false,
    o_direct: bool = false,
    o_dsync: bool = false,
    reflink: bool = false,
    lock_ok: bool = false,
    fsync_ok: bool = false,
    small_fsync_ns: u64 = 0,
    batch_fsync_ns: [16]u64 = .{0} ** 16,

    pub fn fsyncP50Ns(self: Evidence) u64 {
        var sorted = self.batch_fsync_ns;
        std.mem.sort(u64, &sorted, {}, std.sort.asc(u64));
        return sorted[7]; // nearest-rank p50, 16 observations
    }
};

pub fn classify(e: Evidence) Mode {
    if (e.fsync_ok and ((e.facts.rotational == true and e.small_fsync_ns < 50_000) or
        e.fsyncP50Ns() < 20_000)) return .suspect;
    if (!e.fsync_ok or !e.dir_fsync) return .best_effort;
    switch (e.facts.media) {
        .sd, .usb, .removable => return .best_effort,
        else => {},
    }
    // Names identify the class, but never substitute for successful probes.
    for ([_][]const u8{ "fat", "fat32", "vfat", "exfat", "msdos", "tmpfs", "ramfs", "unknown" }) |name|
        if (std.mem.eql(u8, e.facts.fs, name)) return .best_effort;
    return .durable;
}
pub fn check(e: Evidence, options: Options) Refusal!void {
    if (options.integrity == .damaged) return error.Corrupt;
    if (options.write_cell) {
        if (e.facts.readOnly()) return error.ReadOnlyMount;
        if (e.facts.network) {
            if (!e.lock_ok) return error.NetworkLockFailed;
            // An implausible successful flush is not a passed honesty probe.
            if (!e.fsync_ok or classify(e) == .suspect) return error.NetworkSyncFailed;
        } else if (!e.lock_ok) return error.WriterConflict;
    }
    if (!e.rename_atomic and !e.slot_write) return error.NoPublicationPrimitive;
}
pub fn requireServe(mode: Mode, law_receipt_holders: usize) error{InsufficientLawReceiptHolders}!void {
    if (mode == .suspect and law_receipt_holders < 2) return error.InsufficientLawReceiptHolders;
}

pub const Result = struct {
    evidence: Evidence,
    mode: Mode,
    pub fn encode(self: Result, allocator: std.mem.Allocator) ![]u8 {
        return module.encode(allocator, self.evidence);
    }
};
/// 64 MiB total; no wall-time sleeps or throughput heuristics. Errors from the
/// interface propagate, except timed-sync failure becomes explicit evidence.
/// A partial/failed experiment never contributes a false zero-latency sample.
pub fn probe(fs: anytype, options: Options) !Result {
    if (options.integrity == .damaged) return error.Corrupt;
    var e: Evidence = .{ .facts = try fs.facts() };
    if (options.write_cell and e.facts.readOnly()) return error.ReadOnlyMount;
    try fs.begin();
    defer fs.end();
    e.lock_ok = try fs.lockProbe();
    e.rename_atomic = try fs.renameProbe();
    e.slot_write = try fs.slotProbe();
    e.dir_fsync = try fs.directorySync();
    e.o_direct = try fs.availability(.direct);
    e.o_dsync = try fs.availability(.dsync);
    e.reflink = try fs.reflinkProbe();
    e.fsync_ok = true;
    e.small_fsync_ns = fs.timedSync(4096) catch blk: {
        e.fsync_ok = false;
        break :blk 0;
    };
    for (&e.batch_fsync_ns) |*sample| sample.* = fs.timedSync(4 * 1024 * 1024) catch blk: {
        e.fsync_ok = false;
        break :blk 0;
    };
    try check(e, options);
    return .{ .evidence = e, .mode = classify(e) };
}

// probe@1 has exactly the 13 fields closed in 04.3. Concrete types (not
// specified there): flags/free_bytes/fsync_us_p50 = u64; fs/mode = text;
// sector = {logical:u64,physical:u64}; rotational = opt<bool>; others bool.
// Chapter 02 §5: sorted fields, aligned little-endian slots, zero padding,
// tails in field order, no tag/header/envelope in a record. Shape/provenance
// binding is the caller's responsibility.
pub const shape = "\x01\x0b\x0d\x00" ++
    "\x09dir_fsync\x01" ++ "\x05flags\x02" ++ "\x0afree_bytes\x02" ++
    "\x02fs\x06" ++ "\x0cfsync_us_p50\x02" ++ "\x07lock_ok\x01" ++
    "\x04mode\x06" ++ "\x07network\x01" ++ "\x08o_direct\x01" ++
    "\x07reflink\x01" ++ "\x0drename_atomic\x01" ++
    "\x0arotational\x08\x01" ++
    "\x06sector\x0b\x02\x00\x07logical\x02\x08physical\x02";
pub fn shapeAddress() [36]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("RURAL-SHAPE-1");
    h.update(shape);
    return .{ 0x12, 0x20 } ++ h.finalResult() ++ .{ 0, 0 };
}
pub fn encode(allocator: std.mem.Allocator, e: Evidence) ![]u8 {
    // fs is an OS name (ASCII), making UTF-8/NFC validation unambiguous.
    if (e.facts.fs.len == 0 or e.facts.fs.len > 64) return error.InvalidFilesystemName;
    for (e.facts.fs) |c| if (c < 0x21 or c > 0x7e) return error.InvalidFilesystemName;
    const mode = classify(e).stamp();
    const rotation_tail: usize = @intFromBool(e.facts.rotational != null);
    const sector_offset = std.mem.alignForward(usize, 80 + e.facts.fs.len + mode.len + rotation_tail, 8);
    const bytes = try allocator.alloc(u8, sector_offset + 16);
    @memset(bytes, 0);
    bytes[0] = @intFromBool(e.dir_fsync);
    put64(bytes, 8, e.facts.flags);
    put64(bytes, 16, e.facts.free_bytes);
    reference(bytes, 24, 80, e.facts.fs.len);
    put64(bytes, 32, e.fsyncP50Ns() / 1000);
    bytes[40] = @intFromBool(e.lock_ok);
    reference(bytes, 48, 80 + e.facts.fs.len, mode.len);
    bytes[56] = @intFromBool(e.facts.network);
    bytes[57] = @intFromBool(e.o_direct);
    bytes[58] = @intFromBool(e.reflink);
    bytes[59] = @intFromBool(e.rename_atomic);
    @memcpy(bytes[80..][0..e.facts.fs.len], e.facts.fs);
    @memcpy(bytes[80 + e.facts.fs.len ..][0..mode.len], mode);
    if (e.facts.rotational) |rotational| {
        const offset = 80 + e.facts.fs.len + mode.len;
        reference(bytes, 64, offset, 1);
        bytes[offset] = @intFromBool(rotational);
    }
    reference(bytes, 72, sector_offset, 16);
    put64(bytes, sector_offset, e.facts.sector.logical);
    put64(bytes, sector_offset + 8, e.facts.sector.physical);
    return bytes;
}
fn put64(bytes: []u8, at: usize, value: u64) void {
    std.mem.writeInt(u64, bytes[at..][0..8], value, .little);
}
fn reference(bytes: []u8, at: usize, offset: usize, len: usize) void {
    std.mem.writeInt(u32, bytes[at..][0..4], @intCast(offset), .little);
    std.mem.writeInt(u32, bytes[at + 4 ..][0..4], @intCast(len), .little);
}

/// Linux 64-bit real adapter. OS discovery is never inferred from free space,
/// timestamps or block size. Unknown topology remains null/zero. All writes
/// except the retained LOCK inode are in an exclusive random scratch directory.
/// Keep this object alive to retain the write-cell lock; deinit releases it.
/// A local lock test cannot prove cooperation from another host.
pub const Filesystem = struct {
    io: std.Io,
    root: std.Io.Dir,
    scratch: ?std.Io.Dir = null,
    scratch_name: [48]u8 = undefined,
    scratch_len: usize = 0,
    lock_file: ?std.Io.File = null,
    sync_file: ?std.Io.File = null,
    sync_offset: u64 = 0,
    fs_name: [64]u8 = undefined,
    lock_held: bool = false,

    pub fn init(io: std.Io, root: std.Io.Dir) error{UnsupportedPlatform}!Filesystem {
        if (builtin.os.tag != .linux or @sizeOf(usize) != 8) return error.UnsupportedPlatform;
        return .{ .io = io, .root = root };
    }
    pub fn deinit(self: *Filesystem) void {
        self.end();
        if (self.lock_file) |file| file.close(self.io);
        self.lock_file = null;
        self.lock_held = false;
    }
    // Linux statfs ABI on 64-bit architectures (not filesystem block sizes).
    const Statfs = extern struct {
        kind: isize,
        bsize: isize,
        blocks: u64,
        bfree: u64,
        bavail: u64,
        files: u64,
        ffree: u64,
        fsid: [2]i32,
        namelen: isize,
        frsize: isize,
        flags: isize,
        spare: [4]isize,
    };
    pub fn facts(self: *Filesystem) !Facts {
        var stat: Statfs = undefined;
        if (linux.errno(linux.syscall2(.fstatfs, @intCast(self.root.handle), @intFromPtr(&stat))) != .SUCCESS) return error.ProbeIo;
        const kind: usize = @bitCast(stat.kind);
        const name: []const u8 = switch (kind) {
            0xef53 => "ext4",
            0x58465342 => "xfs",
            0x9123683e => "btrfs",
            0x2fc12fc1 => "zfs",
            0xf2f52010 => "f2fs",
            0x4d44 => "vfat",
            0x2011bab0 => "exfat",
            0x6969 => "nfs",
            0xff534d42, 0xfe534d42 => "smb",
            0x01021997 => "9p",
            0x794c7630 => "overlay",
            0x01021994 => "tmpfs",
            0x858458f6 => "ramfs",
            0x65735546 => "fuse",
            else => "unknown",
        };
        var result: Facts = .{
            .fs = name,
            .flags = @bitCast(stat.flags),
            .free_bytes = try std.math.mul(u64, stat.bavail, @intCast(if (stat.frsize > 0) stat.frsize else stat.bsize)),
            .network = kind == 0x6969 or kind == 0xff534d42 or kind == 0xfe534d42 or kind == 0x01021997 or kind == 0x65735546,
        };
        var sx: linux.Statx = undefined;
        var mask: linux.STATX = .BASIC_STATS;
        mask.MNT_ID = true;
        if (linux.errno(linux.statx(self.root.handle, "", linux.AT.EMPTY_PATH, mask, &sx)) == .SUCCESS) {
            if (sx.mask.MNT_ID) {
                if (self.mountType(sx.mnt_id)) |fs| result.fs = fs;
            }
            // Generic FUSE can conceal a network mount. Conservatively require
            // both probes for it too, including when mountinfo is unavailable.
            result.network = result.network or networkType(result.fs);
            var link_buf: [128]u8 = undefined;
            const path = try std.fmt.bufPrint(&link_buf, "/sys/dev/block/{d}:{d}", .{ sx.dev_major, sx.dev_minor });
            var resolved: [4096]u8 = undefined;
            if (std.Io.Dir.cwd().realPathFile(self.io, path, &resolved)) |len| {
                var device: []const u8 = resolved[0..len];
                result.media = if (std.mem.indexOf(u8, device, "/usb") != null) .usb else if (std.mem.indexOf(u8, device, "/mmc") != null) .sd else .unknown;
                // Partitions have no queue directory: inspect the parent disk.
                var depth: usize = 0;
                while (depth < 3) : (depth += 1) {
                    if (self.sysNumber(device, "queue/logical_block_size")) |n| {
                        result.sector.logical = n;
                        result.sector.physical = self.sysNumber(device, "queue/physical_block_size") orelse 0;
                        if (self.sysNumber(device, "queue/rotational")) |r| result.rotational = r != 0;
                        if (result.media == .unknown) {
                            if (self.sysNumber(device, "removable")) |r| result.media = if (r != 0) .removable else .fixed;
                        }
                        break;
                    }
                    device = std.fs.path.dirname(device) orelse break;
                }
            } else |_| {} // virtual/hidden block devices have no queryable class
        }
        return result;
    }
    pub fn networkType(name: []const u8) bool {
        for ([_][]const u8{ "nfs", "nfs4", "smb", "smb3", "cifs", "9p", "ceph", "afs", "coda", "ncpfs" }) |known|
            if (std.mem.eql(u8, name, known)) return true;
        return std.mem.startsWith(u8, name, "fuse");
    }
    /// Match the mount id, never a path prefix (bind mounts/escaped paths).
    pub fn mountInfoType(line: []const u8, mount_id: u64) ?[]const u8 {
        const first_space = std.mem.indexOfScalar(u8, line, ' ') orelse return null;
        const id = std.fmt.parseInt(u64, line[0..first_space], 10) catch return null;
        if (id != mount_id) return null;
        const separator = std.mem.indexOf(u8, line, " - ") orelse return null;
        const rest = line[separator + 3 ..];
        return rest[0 .. std.mem.indexOfScalar(u8, rest, ' ') orelse return null];
    }
    fn mountType(self: *Filesystem, mount_id: u64) ?[]const u8 {
        const file = std.Io.Dir.cwd().openFile(self.io, "/proc/self/mountinfo", .{}) catch return null;
        defer file.close(self.io);
        var buffer: [65536]u8 = undefined;
        var carried: usize = 0;
        var offset: u64 = 0;
        while (true) {
            const n = file.readPositional(self.io, &.{buffer[carried..]}, offset) catch return null;
            if (n == 0) return null;
            offset += n;
            const bytes = buffer[0 .. carried + n];
            var start: usize = 0;
            for (bytes, 0..) |c, i| if (c == '\n') {
                if (mountInfoType(bytes[start..i], mount_id)) |fs| {
                    if (fs.len == 0 or fs.len > self.fs_name.len) return null;
                    @memcpy(self.fs_name[0..fs.len], fs);
                    return self.fs_name[0..fs.len];
                }
                start = i + 1;
            };
            carried = bytes.len - start;
            if (carried == buffer.len) return null;
            std.mem.copyForwards(u8, &buffer, bytes[start..]);
        }
    }
    fn sysNumber(self: *Filesystem, device: []const u8, suffix: []const u8) ?u64 {
        var buf: [4096]u8 = undefined;
        const path = std.fmt.bufPrint(&buf, "{s}/{s}", .{ device, suffix }) catch return null;
        const file = std.Io.Dir.cwd().openFile(self.io, path, .{}) catch return null;
        defer file.close(self.io);
        var data: [64]u8 = undefined;
        const n = file.readPositionalAll(self.io, &data, 0) catch return null;
        return std.fmt.parseInt(u64, std.mem.trim(u8, data[0..n], " \n\r\t"), 10) catch null;
    }
    pub fn begin(self: *Filesystem) !void {
        if (self.scratch != null) return error.ProbeAlreadyRunning;
        var random: [16]u8 = undefined;
        self.io.random(&random);
        const name = try std.fmt.bufPrint(&self.scratch_name, ".rural-probe-{s}", .{std.fmt.bytesToHex(random, .lower)});
        self.scratch_len = name.len;
        try self.root.createDir(self.io, name, .fromMode(0o700));
        errdefer self.root.deleteDir(self.io, name) catch {};
        self.scratch = try self.root.openDir(self.io, name, .{});
        self.sync_offset = 0;
    }
    pub fn end(self: *Filesystem) void {
        if (self.sync_file) |f| f.close(self.io);
        self.sync_file = null;
        if (self.scratch) |dir| {
            dir.close(self.io);
            self.scratch = null;
            self.root.deleteTree(self.io, self.scratch_name[0..self.scratch_len]) catch {};
        }
    }
    pub fn lockProbe(self: *Filesystem) !bool {
        if (self.lock_file == null) self.lock_file = try self.root.createFile(self.io, "LOCK", .{ .read = true, .truncate = false });
        if (!self.lock_held) {
            self.lock_held = self.lock_file.?.tryLock(self.io, .exclusive) catch |err| switch (err) {
                error.FileLocksUnsupported => return false,
                else => return err,
            };
            if (!self.lock_held) return false;
        }
        const other = try self.root.openFile(self.io, "LOCK", .{ .mode = .read_write });
        defer other.close(self.io);
        return !(try other.tryLock(self.io, .exclusive));
    }
    fn write(self: *Filesystem, name: []const u8, bytes: []const u8, data_only: bool) !void {
        const file = try self.scratch.?.createFile(self.io, name, .{});
        defer file.close(self.io);
        try file.writePositionalAll(self.io, bytes, 0);
        if (data_only) {
            if (linux.errno(linux.fdatasync(file.handle)) != .SUCCESS) return error.ProbeIo;
        }
    }
    fn matches(self: *Filesystem, name: []const u8, expected: []const u8) !bool {
        const file = try self.scratch.?.openFile(self.io, name, .{});
        defer file.close(self.io);
        if ((try file.stat(self.io)).size != expected.len) return false;
        var bytes: [64]u8 = undefined;
        const n = try file.readPositionalAll(self.io, bytes[0..expected.len], 0);
        return n == expected.len and std.mem.eql(u8, expected, bytes[0..n]);
    }
    pub fn renameProbe(self: *Filesystem) !bool {
        self.write("old", "old-generation", false) catch return false;
        self.write("new", "new-generation", false) catch return false;
        self.scratch.?.rename("new", self.scratch.?, "old", self.io) catch return false;
        return self.matches("old", "new-generation") catch false;
    }
    pub fn slotProbe(self: *Filesystem) !bool {
        // Fixed eight-byte little-endian generations; both reopen checks must
        // pass, not merely whichever in-memory generation is greater.
        const a = [_]u8{0} ** 8;
        const b = [_]u8{1} ++ .{0} ** 7;
        self.write("slot-a", &a, true) catch return false;
        self.write("slot-b", &b, true) catch return false;
        return (self.matches("slot-a", &a) catch false) and (self.matches("slot-b", &b) catch false) and
            std.mem.readInt(u64, &b, .little) > std.mem.readInt(u64, &a, .little);
    }
    pub fn directorySync(self: *Filesystem) !bool {
        // std.Io may open a directory with O_PATH. Reopen a syncable directory
        // descriptor so EBADF does not masquerade as missing fsync support.
        return self.syncDirectory(self.scratch.?) and self.syncDirectory(self.root);
    }
    fn syncDirectory(self: *Filesystem, dir: std.Io.Dir) bool {
        const fd = linux.openat(dir.handle, ".", .{ .DIRECTORY = true, .CLOEXEC = true }, 0);
        if (linux.errno(fd) != .SUCCESS) return false;
        const file: std.Io.File = .{ .handle = @intCast(fd), .flags = .{ .nonblocking = false } };
        defer file.close(self.io);
        while (true) switch (linux.errno(linux.fsync(file.handle))) {
            .SUCCESS => return true,
            .INTR => continue,
            else => return false,
        };
    }
    pub fn availability(self: *Filesystem, kind: enum { direct, dsync }) !bool {
        const flags: linux.O = .{ .ACCMODE = .RDWR, .CREAT = true, .TRUNC = true, .CLOEXEC = true, .DIRECT = kind == .direct, .DSYNC = kind == .dsync };
        const fd = linux.openat(self.scratch.?.handle, if (kind == .direct) "direct" else "dsync", flags, 0o600);
        if (linux.errno(fd) != .SUCCESS) return false;
        const file: std.Io.File = .{ .handle = @intCast(fd), .flags = .{ .nonblocking = false } };
        defer file.close(self.io);
        var buffer: [4096]u8 align(4096) = .{0xa5} ** 4096;
        file.writePositionalAll(self.io, &buffer, 0) catch return false;
        return true;
    }
    pub fn reflinkProbe(self: *Filesystem) !bool {
        self.write("clone-src", "reflink-probe", false) catch return false;
        const src = try self.scratch.?.openFile(self.io, "clone-src", .{});
        defer src.close(self.io);
        const dst = try self.scratch.?.createFile(self.io, "clone-dst", .{});
        defer dst.close(self.io);
        if (linux.errno(linux.ioctl(dst.handle, 0x40049409, @intCast(src.handle))) != .SUCCESS) return false;
        return self.matches("clone-dst", "reflink-probe") catch false;
    }
    pub fn timedSync(self: *Filesystem, bytes: usize) !u64 {
        if (self.sync_file == null) self.sync_file = try self.scratch.?.createFile(self.io, "honesty", .{});
        var buffer: [65536]u8 = .{0x5a} ** 65536;
        var remaining = bytes;
        while (remaining != 0) {
            const n = @min(remaining, buffer.len);
            try self.sync_file.?.writePositionalAll(self.io, buffer[0..n], self.sync_offset);
            self.sync_offset += n;
            remaining -= n;
        }
        const start = std.Io.Clock.awake.now(self.io);
        try self.sync_file.?.sync(self.io);
        const elapsed = start.durationTo(std.Io.Clock.awake.now(self.io)).toNanoseconds();
        return @intCast(@max(0, elapsed));
    }
};
