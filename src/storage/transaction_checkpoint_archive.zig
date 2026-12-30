//! Durable, private copy of a verified RCP1 dependency set. One file per
//! exact image. Loading always checks every object and is followed by a
//! complete offline replay before a keeper can issue a lease.
const std = @import("std");
const Io = std.Io;
const A = std.mem.Allocator;
const arena = @import("arena.zig");
const retention = @import("transaction_retention.zig");
const image = @import("transaction_checkpoint.zig");
const slots = @import("transaction_slots.zig");
const install = @import("publish_directory.zig").install;
const magic = "RURALRP1";
const prefix = "checkpoint-";
pub const Name = [prefix.len + 68]u8;
pub const Pin = [image.size]u8;
const Header = [magic.len + image.size + 16]u8;
const Row = [34 + 8]u8;

pub fn name(pin: *const Pin) Name {
    return prefix.* ++ arena.hexName(arena.blake3Multihash(pin));
}

fn header(pin: *const Pin, stats: retention.Limits) Header {
    var bytes: Header = undefined;
    bytes[0..magic.len].* = magic.*;
    bytes[magic.len..][0..image.size].* = pin.*;
    std.mem.writeInt(u64, bytes[bytes.len - 16 ..][0..8], stats.objects, .little);
    std.mem.writeInt(u64, bytes[bytes.len - 8 ..], stats.bytes, .little);
    return bytes;
}

fn size(stats: retention.Limits) !u64 {
    const rows = try std.math.mul(u64, stats.objects, @sizeOf(Row));
    return std.math.add(u64, try std.math.add(u64, @sizeOf(Header), rows), stats.bytes);
}

fn matches(left: Io.File.Stat, right: Io.File.Stat) bool {
    return left.kind == .file and right.kind == .file and left.nlink == 1 and right.nlink == 1 and
        left.inode == right.inode and left.size == right.size and
        std.meta.eql(left.mtime, right.mtime) and std.meta.eql(left.ctime, right.ctime);
}

pub const Backing = struct {
    file: Io.File,
    path: Name,
    stat: Io.File.Stat,

    pub fn check(self: *const Backing, io: Io, dir: Io.Dir) !void {
        // This is a replacement/truncation fence. Content authority comes
        // from the live immutable copy validated at construction.
        const listed = dir.statFile(io, &self.path, .{ .follow_symlinks = false }) catch return error.CheckpointUnavailable;
        if (!matches(self.stat, listed) or !matches(self.stat, try self.file.stat(io))) return error.CheckpointUnavailable;
    }

    pub fn close(self: *const Backing, io: Io) void {
        self.file.close(io);
    }
};

fn open(io: Io, dir: Io.Dir, path: Name) !Backing {
    const stat = try dir.statFile(io, &path, .{ .follow_symlinks = false });
    if (stat.kind != .file or stat.nlink != 1 or stat.size < @sizeOf(Header)) return error.Corrupt;
    const file = try dir.openFile(io, &path, .{ .allow_directory = false, .follow_symlinks = false, .lock = .shared, .lock_nonblocking = true });
    errdefer file.close(io);
    const result = Backing{ .file = file, .path = path, .stat = stat };
    try result.check(io, dir);
    return result;
}

fn put(io: Io, file: Io.File, off: *u64, data: []const u8) !void {
    const end = try std.math.add(u64, off.*, data.len);
    try file.writePositionalAll(io, data, off.*);
    off.* = end;
}

// Admit the header and its limits before reading any payload. A sequential
// reader can then fetch many small records with a single positional read.
pub const chunk_size = 64 * 1024;
const Reader = Io.File.Reader;

fn readHeader(io: Io, backing: *const Backing) !Header {
    var raw: Header = undefined;
    if (try backing.file.readPositionalAll(io, &raw, 0) != raw.len) return error.Corrupt;
    return raw;
}

fn body(io: Io, backing: *const Backing, buffer: *[chunk_size]u8) !Reader {
    var reader = backing.file.reader(io, buffer);
    try reader.seekTo(@sizeOf(Header));
    return reader;
}

fn next(reader: *Reader, n: usize) ![]const u8 {
    return reader.interface.take(n) catch |err| switch (err) {
        error.EndOfStream => error.Corrupt,
        error.ReadFailed => reader.err orelse error.Unexpected,
    };
}

fn compare(reader: *Reader, bytes: []const u8) !void {
    var rest = bytes;
    while (rest.len > 0) {
        const n = @min(rest.len, chunk_size);
        if (!std.mem.eql(u8, try next(reader, n), rest[0..n])) return error.Corrupt;
        rest = rest[n..];
    }
}

fn frame(record: retention.Record) Row {
    var row: Row = undefined;
    row[0..34].* = record.hash;
    std.mem.writeInt(u64, row[34..], record.bytes.len, .little);
    return row;
}

fn publish(io: Io, dir: Io.Dir, path: Name, pin: *const Pin, snapshot: *const retention.Snapshot) !void {
    var random: [16]u8 = undefined;
    try io.randomSecure(&random);
    const tmp = ".rural-retaining-".* ++ std.fmt.bytesToHex(random, .lower);
    const file = try dir.createFile(io, &tmp, .{ .exclusive = true, .permissions = .fromMode(0o600) });
    defer file.close(io);
    errdefer dir.deleteFile(io, &tmp) catch {};
    var off: u64 = 0;
    try put(io, file, &off, &header(pin, snapshot.stats()));
    var i: usize = 0;
    while (snapshot.at(i)) |record| : (i += 1) {
        try put(io, file, &off, &frame(record));
        try put(io, file, &off, record.bytes);
    }
    if (off != try size(snapshot.stats())) return error.Corrupt;
    try slots.barrier(io, file);
    try install(io, dir, &tmp, dir, &path);
}

/// Never replace an existing file. An interrupted or repeated installation
/// can succeed only by matching every persisted byte to the verified set.
pub fn save(io: Io, dir: Io.Dir, pin: *const Pin, snapshot: *const retention.Snapshot) !Backing {
    const path = name(pin);
    if (dir.statFile(io, &path, .{ .follow_symlinks = false })) |_| {} else |err| switch (err) {
        error.FileNotFound => try publish(io, dir, path, pin, snapshot),
        else => return err,
    }
    const backing = try open(io, dir, path);
    errdefer backing.close(io);
    if (backing.stat.size != try size(snapshot.stats())) return error.Corrupt;
    const actual = try readHeader(io, &backing);
    if (!std.mem.eql(u8, &actual, &header(pin, snapshot.stats()))) return error.Corrupt;
    var buffer: [chunk_size]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    var reader = try body(io, &backing, &buffer);
    var i: usize = 0;
    while (snapshot.at(i)) |record| : (i += 1) {
        try compare(&reader, &frame(record));
        try compare(&reader, record.bytes);
    }
    if (reader.logicalPos() != backing.stat.size) return error.Corrupt;
    const parent = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer parent.close(io);
    try slots.barrier(io, parent);
    try backing.check(io, dir);
    return backing;
}

pub const RecordHeader = struct { hash: retention.Hash, len: u64 };

/// Owns the backing until the caller closes or transfers it. Keep the stream
/// at a stable address once reads begin and wipe the buffer after use. The
/// consumer must authenticate each payload against its record hash.
pub const Stream = struct {
    backing: Backing,
    stats: retention.Limits,
    io: Io,
    reader: ?Reader = null,
    buffer: [chunk_size]u8 = undefined,
    last: retention.Hash = @splat(0),
    rows_left: u64,
    bytes_left: u64,
    record_left: u64 = 0,

    /// Call once per advertised object after consuming the preceding payload.
    pub fn nextRecord(self: *Stream) !RecordHeader {
        if (self.rows_left == 0 or self.record_left != 0) return error.Corrupt;
        if (self.reader == null) self.reader = try body(self.io, &self.backing, &self.buffer);
        const row = try next(&self.reader.?, @sizeOf(Row));
        const hash = row[0..34].*;
        const len = std.mem.readInt(u64, row[34..42], .little);
        if (std.mem.order(u8, &self.last, &hash) != .lt or
            len > self.bytes_left or len > (arena.Options{}).max_blob_bytes) return error.Corrupt;
        self.last = hash;
        self.rows_left -= 1;
        self.bytes_left -= len;
        self.record_left = len;
        return .{ .hash = hash, .len = len };
    }

    /// The returned bytes are borrowed until the next stream operation.
    pub fn readChunk(self: *Stream, n: usize) ![]const u8 {
        if (n > chunk_size or n > self.record_left) return error.Corrupt;
        const reader = if (self.reader) |*reader| reader else return error.Corrupt;
        const bytes = try next(reader, n);
        self.record_left -= n;
        return bytes;
    }

    fn readLarge(self: *Stream, destination: []u8) !void {
        const reader = &self.reader.?;
        reader.interface.readSliceAll(destination) catch |err| switch (err) {
            error.EndOfStream => return error.Corrupt,
            error.ReadFailed => return reader.err orelse error.Unexpected,
        };
        self.record_left -= destination.len;
    }

    pub fn finish(self: *Stream, io: Io, dir: Io.Dir) !void {
        if (self.rows_left != 0 or self.bytes_left != 0 or self.record_left != 0 or
            self.reader.?.logicalPos() != self.backing.stat.size) return error.Corrupt;
        try self.backing.check(io, dir);
    }

    pub fn wipe(self: *Stream) void {
        std.crypto.secureZero(u8, &self.buffer);
    }
};

pub fn openStream(io: Io, dir: Io.Dir, pin: *const Pin, limits: retention.Limits) !Stream {
    const backing = try open(io, dir, name(pin));
    errdefer backing.close(io);
    const raw = try readHeader(io, &backing);
    const stats: retention.Limits = .{
        .objects = std.mem.readInt(u64, raw[raw.len - 16 ..][0..8], .little),
        .bytes = std.mem.readInt(u64, raw[raw.len - 8 ..], .little),
    };
    if (!std.mem.eql(u8, &raw, &header(pin, stats)) or stats.objects == 0) return error.Corrupt;
    if (stats.objects > limits.objects or stats.bytes > limits.bytes) return error.RetentionLimit;
    if (backing.stat.size != (size(stats) catch return error.Corrupt)) return error.Corrupt;
    return .{ .backing = backing, .stats = stats, .io = io, .rows_left = stats.objects, .bytes_left = stats.bytes };
}

pub const Loaded = struct { backing: Backing, snapshot: *retention.Snapshot };

pub fn load(a: A, io: Io, dir: Io.Dir, pin: *const Pin, limits: retention.Limits) !Loaded {
    var stream = try openStream(io, dir, pin, limits);
    errdefer stream.backing.close(io);
    defer stream.wipe();
    var builder = retention.Builder.init(a, limits);
    defer builder.deinit();
    var i: u64 = 0;
    while (i < stream.stats.objects) : (i += 1) {
        const record = try stream.nextRecord();
        const n = std.math.cast(usize, record.len) orelse return error.RetentionLimit;
        // Builder.put authenticates the payload and makes an owned copy
        // before any further operation can invalidate the borrowed slice.
        const scratch = if (n > chunk_size) try a.alloc(u8, n) else null;
        defer if (scratch) |large| {
            std.crypto.secureZero(u8, large);
            a.free(large);
        };
        const bytes = if (scratch) |large| data: {
            try stream.readLarge(large);
            break :data large;
        } else try stream.readChunk(n);
        builder.put(record.hash, bytes) catch |err| return if (err == error.HashMismatch) error.Corrupt else err;
    }
    try stream.finish(io, dir);
    return .{ .backing = stream.backing, .snapshot = try builder.finish() };
}

/// Reacquire the durable side of a live handoff. This validates the admitted
/// envelope only. The independently held read-only file supplies the bytes.
pub fn reopenBacking(io: Io, dir: Io.Dir, pin: *const Pin, stats: retention.Limits) !Backing {
    const backing = try open(io, dir, name(pin));
    errdefer backing.close(io);
    if (backing.stat.size != try size(stats)) return error.Corrupt;
    if (!std.mem.eql(u8, &try readHeader(io, &backing), &header(pin, stats))) return error.Corrupt;
    try backing.check(io, dir);
    return backing;
}
