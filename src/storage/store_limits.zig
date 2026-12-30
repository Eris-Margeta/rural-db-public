//! Durable per-store receipt/result table cap.
//! Chosen at store create, written beside the journal, and winning on reopen.
//! Journal frames and the checkpoint image stay unchanged.

const std = @import("std");
const Io = std.Io;
const Dir = Io.Dir;

pub const file_name = "table.limits";
pub const magic = "RURALLIM";
pub const format_version: u32 = 1;
pub const file_size: usize = magic.len + 4 + 4;

pub const default_max_receipts: usize = 100_000;
pub const min_max_receipts: usize = 1_024;
pub const max_max_receipts: usize = 1_000_000;

pub fn validate(max_receipts: usize) error{InvalidLimits}!void {
    if (max_receipts < min_max_receipts or max_receipts > max_max_receipts) return error.InvalidLimits;
}

/// Writes an exclusive durable file. Caller holds the store directory lock.
pub fn write(io: Io, dir: Dir, max_receipts: usize) !void {
    try validate(max_receipts);
    var file = try dir.createFile(io, file_name, .{
        .read = true,
        .truncate = false,
        .exclusive = true,
        .permissions = .fromMode(0o600),
    });
    errdefer {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        dir.deleteFile(io, file_name) catch {};
    }
    defer file.close(io);
    var bytes: [file_size]u8 = undefined;
    encode(&bytes, max_receipts);
    try file.writePositionalAll(io, &bytes, 0);
    try file.sync(io);
}

/// Reads and validates a present file. Missing file returns null.
pub fn read(io: Io, dir: Dir) !?usize {
    const file = dir.openFile(io, file_name, .{ .allow_directory = false, .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer file.close(io);
    const before = try file.stat(io);
    if (before.kind != .file or before.size != file_size) return error.InvalidStoreLimits;
    var bytes: [file_size]u8 = undefined;
    const n = try file.readPositionalAll(io, &bytes, 0);
    const after = try file.stat(io);
    if (n != file_size or after.kind != .file or after.size != file_size or before.inode != after.inode or
        !std.meta.eql(before.mtime, after.mtime) or !std.meta.eql(before.ctime, after.ctime)) return error.InvalidStoreLimits;
    return try decode(&bytes);
}

fn encode(out: *[file_size]u8, max_receipts: usize) void {
    @memcpy(out[0..magic.len], magic);
    std.mem.writeInt(u32, out[magic.len..][0..4], format_version, .little);
    std.mem.writeInt(u32, out[magic.len + 4 ..][0..4], @intCast(max_receipts), .little);
}

fn decode(bytes: *const [file_size]u8) !usize {
    if (!std.mem.eql(u8, bytes[0..magic.len], magic)) return error.InvalidStoreLimits;
    const version = std.mem.readInt(u32, bytes[magic.len..][0..4], .little);
    if (version != format_version) return error.UnsupportedStoreLimitsVersion;
    const max_receipts = std.mem.readInt(u32, bytes[magic.len + 4 ..][0..4], .little);
    try validate(max_receipts);
    return max_receipts;
}

test "store limits encode decode and reject out of range" {
    var bytes: [file_size]u8 = undefined;
    encode(&bytes, 4_096);
    try std.testing.expectEqual(@as(usize, 4_096), try decode(&bytes));
    try std.testing.expectError(error.InvalidLimits, validate(1_023));
    try std.testing.expectError(error.InvalidLimits, validate(1_000_001));
    try validate(default_max_receipts);
    try validate(min_max_receipts);
    try validate(max_max_receipts);
}

test "store limits roundtrip on a fresh directory" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try std.testing.expect(try read(std.testing.io, tmp.dir) == null);
    try write(std.testing.io, tmp.dir, 4_096);
    try std.testing.expectEqual(@as(usize, 4_096), (try read(std.testing.io, tmp.dir)).?);
    try std.testing.expectError(error.PathAlreadyExists, write(std.testing.io, tmp.dir, 8_192));
}

test "store limits validate boundary values" {
    try std.testing.expectError(error.InvalidLimits, validate(0));
    try std.testing.expectError(error.InvalidLimits, validate(min_max_receipts - 1));
    try std.testing.expectError(error.InvalidLimits, validate(max_max_receipts + 1));
    try validate(min_max_receipts);
    try validate(max_max_receipts);
}

test "store limits write boundary values" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try std.testing.expectError(error.InvalidLimits, write(std.testing.io, tmp.dir, 0));
    try std.testing.expect(try read(std.testing.io, tmp.dir) == null);
    try std.testing.expectError(error.InvalidLimits, write(std.testing.io, tmp.dir, max_max_receipts + 1));
    try std.testing.expect(try read(std.testing.io, tmp.dir) == null);
    try write(std.testing.io, tmp.dir, max_max_receipts);
    try std.testing.expectEqual(@as(usize, max_max_receipts), (try read(std.testing.io, tmp.dir)).?);
}

test "store limits decode boundary values and max roundtrip" {
    var bytes: [file_size]u8 = undefined;
    encode(&bytes, 0);
    try std.testing.expectError(error.InvalidLimits, decode(&bytes));
    encode(&bytes, max_max_receipts + 1);
    try std.testing.expectError(error.InvalidLimits, decode(&bytes));
    encode(&bytes, max_max_receipts);
    try std.testing.expectEqual(@as(usize, max_max_receipts), try decode(&bytes));
}
