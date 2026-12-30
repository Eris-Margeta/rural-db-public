//! Check the exact closed archive layout against addresses visited by replay.
//! The caller holds the exclusive host guard across replay and this walk.
//! Content verification belongs to replay. Directory iteration uses private
//! handles and never changes the caller's directory cursor.
const std = @import("std");
const arena = @import("arena.zig");
const Io = std.Io;
const AddressSet = std.AutoHashMapUnmanaged(arena.Hash, void);

pub fn verify(io: Io, dir: Io.Dir, seen: *const AddressSet) !void {
    const root = try openDirectory(io, dir, ".");
    defer root.close(io);
    var root_entries = root.iterate();
    var closure = false;
    var storage = false;
    var left: usize = seen.count();
    while (try root_entries.next(io)) |entry| {
        if (std.mem.eql(u8, entry.name, "CLOSURE")) {
            if (closure) return error.UnexpectedLayout;
            try singleFile(io, root, entry.name);
            closure = true;
        } else if (std.mem.eql(u8, entry.name, "arena")) {
            if (storage) return error.UnexpectedLayout;
            const objects = try openDirectory(io, root, entry.name);
            defer objects.close(io);
            try verifyArena(io, objects, seen, &left);
            storage = true;
        } else return error.UnexpectedLayout;
    }
    if (!closure or !storage or left != 0) return error.UnexpectedLayout;
}

fn verifyArena(io: Io, dir: Io.Dir, seen: *const AddressSet, left: *usize) !void {
    var shards = dir.iterate();
    var visited = std.StaticBitSet(256).initEmpty();
    while (try shards.next(io)) |entry| {
        if (entry.name.len != 2 or left.* == 0) return error.UnexpectedLayout;
        var index: [1]u8 = undefined;
        _ = std.fmt.hexToBytes(&index, entry.name) catch return error.UnexpectedLayout;
        const name = std.fmt.bytesToHex(index, .lower);
        if (!std.mem.eql(u8, entry.name, &name) or visited.isSet(index[0])) return error.UnexpectedLayout;
        visited.set(index[0]);
        const shard = try openDirectory(io, dir, &name);
        defer shard.close(io);
        try verifyShard(io, shard, &name, seen, left);
    }
}

fn verifyShard(io: Io, dir: Io.Dir, name: *const [2]u8, seen: *const AddressSet, left: *usize) !void {
    var entries = dir.iterate();
    const before = left.*;
    while (try entries.next(io)) |entry| {
        if (left.* == 0 or entry.name.len != 2 * @sizeOf(arena.Hash) or
            !std.mem.eql(u8, entry.name[4..6], name)) return error.UnexpectedLayout;
        var address: arena.Hash = undefined;
        _ = std.fmt.hexToBytes(&address, entry.name) catch return error.UnexpectedLayout;
        if (address[0] != 0x1e or address[1] != 0x20 or
            !std.mem.eql(u8, entry.name, &arena.hexName(address)) or !seen.contains(address))
            return error.UnexpectedLayout;
        try singleFile(io, dir, entry.name);
        left.* -= 1;
    }
    // A canonical address has one possible path. Under the exclusive guard,
    // a scan of unique paths plus a matching count proves exact set equality.
    if (left.* == before) return error.UnexpectedLayout;
}

fn openDirectory(io: Io, dir: Io.Dir, name: []const u8) !Io.Dir {
    return dir.openDir(io, name, .{ .iterate = true, .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound, error.SymLinkLoop, error.NotDir => error.UnexpectedLayout,
        else => err,
    };
}

fn singleFile(io: Io, dir: Io.Dir, name: []const u8) !void {
    const stat = dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound, error.SymLinkLoop, error.NotDir => return error.UnexpectedLayout,
        else => return err,
    };
    if (stat.kind != .file or stat.nlink != 1) return error.UnexpectedLayout;
}

const e = std.testing;
const test_io = e.io;
const a = e.allocator;

fn fixture(dir: Io.Dir) !Io.Dir {
    try dir.writeFile(test_io, .{ .sub_path = "CLOSURE", .data = "fixture closure" });
    try dir.createDir(test_io, "arena", .fromMode(0o700));
    return dir.openDir(test_io, "arena", .{ .follow_symlinks = false });
}

fn blobPath(address: arena.Hash) [71]u8 {
    const name = arena.hexName(address);
    return name[4..6].* ++ [_]u8{'/'} ++ name;
}

fn putBlob(dir: Io.Dir, bytes: []const u8) !arena.Hash {
    const address = arena.blake3Multihash(bytes);
    const path = blobPath(address);
    dir.createDir(test_io, path[0..2], .fromMode(0o700)) catch |err| switch (err) {
        error.PathAlreadyExists => {},
        else => return err,
    };
    try dir.writeFile(test_io, .{ .sub_path = &path, .data = bytes });
    return address;
}

test "custody restore layout matches exactly the replay address set on independent directory handles" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const data = try fixture(tmp.dir);
    defer data.close(test_io);
    const first = try putBlob(data, "first");
    const second = try putBlob(data, "second");
    var seen: AddressSet = .empty;
    defer seen.deinit(a);
    try seen.put(a, first, {});
    try seen.put(a, second, {});
    try verify(test_io, tmp.dir, &seen);
    try verify(test_io, tmp.dir, &seen);

    const missing = arena.blake3Multihash("missing replay member");
    try seen.put(a, missing, {});
    try e.expectError(error.UnexpectedLayout, verify(test_io, tmp.dir, &seen));
    try e.expect(seen.remove(missing));
    _ = try putBlob(data, "not part of the replay");
    try e.expectError(error.UnexpectedLayout, verify(test_io, tmp.dir, &seen));
}

test "custody restore layout rejects active-store metadata, missing members and empty shards" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const data = try fixture(tmp.dir);
    defer data.close(test_io);
    var seen: AddressSet = .empty;
    defer seen.deinit(a);
    const address = try putBlob(data, "part");
    try seen.put(a, address, {});
    try verify(test_io, tmp.dir, &seen);

    for ([_][]const u8{ "FORMAT", "LOCK", "TXN-SLOT-0", ".restore-leftover" }) |name| {
        try tmp.dir.writeFile(test_io, .{ .sub_path = name, .data = "" });
        try e.expectError(error.UnexpectedLayout, verify(test_io, tmp.dir, &seen));
        try tmp.dir.deleteFile(test_io, name);
    }

    const path = blobPath(address);
    const empty = if (std.mem.eql(u8, path[0..2], "00")) "ff" else "00";
    try data.createDir(test_io, empty, .fromMode(0o700));
    try e.expectError(error.UnexpectedLayout, verify(test_io, tmp.dir, &seen));
    try data.deleteDir(test_io, empty);

    try tmp.dir.deleteFile(test_io, "CLOSURE");
    try e.expectError(error.UnexpectedLayout, verify(test_io, tmp.dir, &seen));
    try tmp.dir.symLink(test_io, "arena", "CLOSURE", .{ .is_directory = true });
    try e.expectError(error.UnexpectedLayout, verify(test_io, tmp.dir, &seen));
}

test "custody restore layout rejects noncanonical names, misplaced addresses and aliases" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const data = try fixture(tmp.dir);
    defer data.close(test_io);
    const address = try putBlob(data, "one");
    const path = blobPath(address);
    var seen: AddressSet = .empty;
    defer seen.deinit(a);
    try seen.put(a, address, {});

    try data.hardLink(&path, tmp.dir, "elsewhere", test_io, .{});
    try e.expectError(error.UnexpectedLayout, verify(test_io, tmp.dir, &seen));
    try tmp.dir.deleteFile(test_io, "elsewhere");

    try data.deleteFile(test_io, &path);
    try tmp.dir.writeFile(test_io, .{ .sub_path = "external", .data = "one" });
    const target = "../../external";
    try data.symLink(test_io, target, &path, .{});
    try e.expectError(error.UnexpectedLayout, verify(test_io, tmp.dir, &seen));
    try data.deleteFile(test_io, &path);

    var uppercase = path;
    uppercase[4] = 'E';
    try data.writeFile(test_io, .{ .sub_path = &uppercase, .data = "one" });
    try e.expectError(error.UnexpectedLayout, verify(test_io, tmp.dir, &seen));
    try data.deleteFile(test_io, &uppercase);
    try data.deleteDir(test_io, path[0..2]);

    var misplaced = path;
    misplaced[0..2].* = if (std.mem.eql(u8, path[0..2], "00")) "ff".* else "00".*;
    try data.createDir(test_io, misplaced[0..2], .fromMode(0o700));
    try data.writeFile(test_io, .{ .sub_path = &misplaced, .data = "one" });
    try e.expectError(error.UnexpectedLayout, verify(test_io, tmp.dir, &seen));
    try data.deleteFile(test_io, &misplaced);
    try data.deleteDir(test_io, misplaced[0..2]);
    try data.symLink(test_io, "../arena", path[0..2], .{ .is_directory = true });
    try e.expectError(error.UnexpectedLayout, verify(test_io, tmp.dir, &seen));
}
