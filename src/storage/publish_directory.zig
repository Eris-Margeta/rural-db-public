//! Atomic same-filesystem directory installation. Both parents are already
//! open. The caller must sync the directory contents and both parent entries.
const std = @import("std");
const Io = std.Io;

const DarwinPublication = struct {
    extern "c" fn renameatx_np(old_fd: c_int, old_path: [*:0]const u8, new_fd: c_int, new_path: [*:0]const u8, flags: c_uint) c_int;
};

/// Check user-selected names before looking up or creating a store.
/// A crash can leave complete but unpublished staging directories.
/// Reserve the ASCII prefix on every host, including case-folding volumes.
pub fn validateDestination(name: []const u8, comptime private_prefix: []const u8) !void {
    if (name.len > 255) return error.NameTooLong;
    if (name.len == 0 or std.mem.indexOfAny(u8, name, "/\\\x00") != null or
        std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.InvalidPath;
    // Both reserved prefixes contain an s. Case-insensitive APFS
    // also accepts the long s in its place. Reserve it on creation.
    var folded: [255]u8 = undefined;
    const count = std.mem.replace(u8, name, "\u{017f}", "s", &folded);
    if (std.ascii.startsWithIgnoreCase(folded[0 .. name.len - count], private_prefix))
        return error.InvalidPath;
}

/// For non-ASCII lookups check the directory actually opened as well.
/// The filesystem owns normalization. Never reopen by this path.
pub fn checkOpenedDestination(io: Io, dir: Io.Dir, requested: []const u8, comptime private_prefix: []const u8) !void {
    for (requested) |c| {
        if (std.ascii.isAscii(c)) continue;
        var buffer: [std.fs.max_path_bytes]u8 = undefined;
        const path = buffer[0..try dir.realPath(io, &buffer)];
        try validateDestination(std.fs.path.basename(path), private_prefix);
        return;
    }
}

pub fn install(io: Io, parent: Io.Dir, staging: []const u8, target: Io.Dir, destination: []const u8) !void {
    for ([_][]const u8{ staging, destination }) |name| {
        if (name.len > 255) return error.NameTooLong;
        if (name.len == 0 or std.mem.indexOfAny(u8, name, "/\x00") != null or
            std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.InvalidPath;
    }
    if (comptime @import("builtin").os.tag != .macos)
        return Io.Dir.renamePreserve(parent, staging, target, destination, io);
    // Zig 0.16's Mac Io renamePreserve uses hard links, which cannot publish a
    // directory. Darwin RENAME_EXCL provides the required atomic no-replace call.
    var from: [255:0]u8 = @splat(0);
    var to: [255:0]u8 = @splat(0);
    @memcpy(from[0..staging.len], staging);
    @memcpy(to[0..destination.len], destination);
    try io.checkCancel();
    const result = DarwinPublication.renameatx_np(parent.handle, &from, target.handle, &to, 0x4);
    // No cancellation/I/O after syscall success until the caller marks published.
    return switch (std.c.errno(result)) {
        .SUCCESS => {},
        .EXIST, .NOTEMPTY => error.PathAlreadyExists,
        .ACCES => error.AccessDenied,
        .PERM => error.PermissionDenied,
        .NOENT => error.FileNotFound,
        .NOTDIR => error.NotDir,
        .ISDIR => error.IsDir,
        .NAMETOOLONG => error.NameTooLong,
        .ROFS => error.ReadOnlyFileSystem,
        .NOSPC => error.NoSpaceLeft,
        .DQUOT => error.DiskQuota,
        .IO => error.InputOutput,
        .BUSY => error.FileBusy,
        .XDEV => error.RenameAcrossMountPoints,
        .INVAL, .OPNOTSUPP, .NOSYS => error.OperationUnsupported,
        else => error.Unexpected,
    };
}

test "directory installation moves a cross-parent staging directory without replacing existing destinations" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const source = try tmp.dir.createDirPathOpen(io, "source", .{});
    defer source.close(io);
    const target = try tmp.dir.createDirPathOpen(io, "target", .{});
    defer target.close(io);

    try source.createDir(io, "staged", .default_dir);
    try source.writeFile(io, .{ .sub_path = "staged/marker", .data = "staging contents" });
    try target.createDir(io, "empty", .default_dir);
    try target.createDir(io, "full", .default_dir);
    try target.writeFile(io, .{ .sub_path = "full/marker", .data = "destination contents" });

    try std.testing.expectError(error.PathAlreadyExists, install(io, source, "staged", target, "empty"));
    const empty = try target.openDir(io, "empty", .{ .iterate = true });
    defer empty.close(io);
    var empty_entries = empty.iterate();
    try std.testing.expect((try empty_entries.next(io)) == null);
    try expectMarker(source, "staged/marker", "staging contents");

    try std.testing.expectError(error.PathAlreadyExists, install(io, source, "staged", target, "full"));
    try expectMarker(target, "full/marker", "destination contents");
    try expectMarker(source, "staged/marker", "staging contents");

    try install(io, source, "staged", target, "published");
    try std.testing.expectError(error.FileNotFound, source.access(io, "staged", .{}));
    try expectMarker(target, "published/marker", "staging contents");
}

test "directory installation rejects malformed paths without changing either parent" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const source = try tmp.dir.createDirPathOpen(io, "source", .{ .open_options = .{ .iterate = true } });
    defer source.close(io);
    const target = try tmp.dir.createDirPathOpen(io, "target", .{ .open_options = .{ .iterate = true } });
    defer target.close(io);

    try source.createDir(io, "staged", .default_dir);
    try source.writeFile(io, .{ .sub_path = "staged/marker", .data = "staging contents" });

    const invalid_names = [_][]const u8{ "", ".", "..", "./staged", "../leaked", "staged\x00tail" };
    for (invalid_names) |name| {
        try std.testing.expectError(error.InvalidPath, install(io, source, name, target, "published"));
        try std.testing.expectError(error.InvalidPath, install(io, source, "staged", target, name));
    }
    const too_long = "x" ** 256;
    try std.testing.expectError(error.NameTooLong, install(io, source, too_long, target, "published"));
    try std.testing.expectError(error.NameTooLong, install(io, source, "staged", target, too_long));

    var target_entries = target.iterate();
    try std.testing.expect((try target_entries.next(io)) == null);
    var source_entries = source.iterate();
    const staged = (try source_entries.next(io)) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("staged", staged.name);
    try std.testing.expect((try source_entries.next(io)) == null);
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "leaked", .{}));
    try expectMarker(source, "staged/marker", "staging contents");
}

fn expectMarker(dir: Io.Dir, path: []const u8, expected: []const u8) !void {
    const allocator = std.testing.allocator;
    const bytes = try dir.readFileAlloc(std.testing.io, path, allocator, .limited(64));
    defer allocator.free(bytes);
    try std.testing.expectEqualStrings(expected, bytes);
}

test "directory installation checks the opened name and permits ordinary Unicode leaves" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const prefix = ".rural-tx-stage-";
    const good = "Žetva";
    try validateDestination(good, prefix);
    const ordinary = try tmp.dir.createDirPathOpen(io, good, .{});
    defer ordinary.close(io);
    try checkOpenedDestination(io, ordinary, good, prefix);
    const staged = try tmp.dir.createDirPathOpen(io, prefix ++ "private", .{});
    defer staged.close(io);
    // Simulate a filesystem resolving a different Unicode spelling
    // to the already-open private directory on any test host.
    try std.testing.expectError(error.InvalidPath, checkOpenedDestination(io, staged, good, prefix));
}
