//! Optional RU-05 eviction order, oldest first. The journal remains the
//! enrollment authority. The caller serializes access under its writer
//! lock and intersects recovered IDs with the journal's live clients.

const std = @import("std");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const Id = [16]u8;
pub const name = "private-order";
pub const temp_name = name ++ ".tmp";
pub const max_ids = 1152;

const magic = "RURORD1\x00";
const store_at = magic.len;
const count_at = store_at + @sizeOf(Id);
const header_len = count_at + @sizeOf(u16);
const min_len = header_len + Sha256.digest_length;
const max_len = min_len + max_ids * @sizeOf(Id);

pub fn save(a: Allocator, io: Io, dir: Io.Dir, store: Id, ids: []const Id) !void {
    try validateIds(ids);
    const bytes = try a.alloc(u8, min_len + ids.len * @sizeOf(Id));
    defer a.free(bytes);
    @memcpy(bytes[0..store_at], magic);
    bytes[store_at..count_at].* = store;
    std.mem.writeInt(u16, bytes[count_at..header_len], @intCast(ids.len), .little);
    @memcpy(bytes[header_len .. bytes.len - Sha256.digest_length], std.mem.sliceAsBytes(ids));
    checksum(bytes);

    // Refuse to replace an unexpected object at the live name. An ordinary
    // file may be replaced even when its old advisory contents are obsolete.
    if (try statLive(io, dir)) |existing| {
        if (existing.kind != .file or existing.nlink != 1) return error.Corrupt;
    }
    // A prior crash can leave staging behind. Unlink only that private name,
    // with an exclusive create so an existing link can never be opened.
    dir.deleteFile(io, temp_name) catch |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    };
    const file = try dir.createFile(io, temp_name, .{ .exclusive = true, .permissions = .fromMode(0o600) });
    defer file.close(io);
    var staged = true;
    defer if (staged) dir.deleteFile(io, temp_name) catch {};
    try file.writePositionalAll(io, bytes, 0);
    try file.sync(io);
    try dir.rename(temp_name, dir, name, io);
    staged = false;
    const directory = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer directory.close(io);
    try directory.sync(io);
}

pub fn load(a: Allocator, io: Io, dir: Io.Dir, store: Id) ![]Id {
    const expected = (try statLive(io, dir)) orelse return a.alloc(Id, 0);
    // Inspect the name before opening, so a special file is refused without
    // reading it. Recheck the opened inode before using its bounded size.
    if (!validFile(expected)) return error.Corrupt;
    const file = dir.openFile(io, name, .{ .allow_directory = false, .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound, error.SymLinkLoop, error.IsDir => return error.Corrupt,
        else => return err,
    };
    defer file.close(io);
    const stat = try file.stat(io);
    if (!validFile(stat) or stat.inode != expected.inode or stat.size != expected.size) return error.Corrupt;
    const size: usize = @intCast(stat.size);
    const bytes = try a.alloc(u8, size + 1);
    defer a.free(bytes);
    if (try file.readPositionalAll(io, bytes, 0) != size) return error.Corrupt;
    const ids = try decode(bytes[0..size], store);
    return a.dupe(Id, ids);
}

fn statLive(io: Io, dir: Io.Dir) !?Io.File.Stat {
    return dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
}

fn validFile(stat: Io.File.Stat) bool {
    return stat.kind == .file and stat.nlink == 1 and
        stat.size >= min_len and stat.size <= max_len;
}

fn checksum(bytes: []u8) void {
    const end = bytes.len - Sha256.digest_length;
    Sha256.hash(bytes[0..end], bytes[end..][0..Sha256.digest_length], .{});
}

fn decode(bytes: []const u8, store: Id) ![]const Id {
    if (bytes.len < min_len or bytes.len > max_len or
        !std.mem.eql(u8, bytes[0..store_at], magic) or
        !std.mem.eql(u8, bytes[store_at..count_at], &store)) return error.Corrupt;
    const count: usize = std.mem.readInt(u16, bytes[count_at..header_len], .little);
    if (count > max_ids or bytes.len != min_len + count * @sizeOf(Id)) return error.Corrupt;
    const end = bytes.len - Sha256.digest_length;
    var digest: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(bytes[0..end], &digest, .{});
    if (!std.mem.eql(u8, bytes[end..], &digest)) return error.Corrupt;
    const ids = std.mem.bytesAsSlice(Id, bytes[header_len..end]);
    try validateIds(ids);
    return ids;
}

fn validateIds(ids: []const Id) !void {
    if (ids.len > max_ids) return error.Corrupt;
    if (ids.len < 2) return;
    var scratch: [max_ids]Id = undefined;
    const sorted = scratch[0..ids.len];
    @memcpy(sorted, ids);
    std.mem.sort(Id, sorted, {}, idLess);
    for (sorted[0 .. sorted.len - 1], sorted[1..]) |left, right|
        if (std.mem.eql(u8, &left, &right)) return error.Corrupt;
}

fn idLess(_: void, left: Id, right: Id) bool {
    return std.mem.lessThan(u8, &left, &right);
}

test "transaction legacy order optional, oldest first, and stale temp is ignored" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = [_]u8{1} ** 16;
    const ids = [_]Id{ [_]u8{9} ** 16, [_]u8{3} ** 16, [_]u8{2} ** 16 };

    const missing = try load(a, io, tmp.dir, store);
    defer a.free(missing);
    try std.testing.expectEqual(@as(usize, 0), missing.len);

    try save(a, io, tmp.dir, store, &ids);
    try tmp.dir.writeFile(io, .{ .sub_path = temp_name, .data = "torn" });
    const first = try load(a, io, tmp.dir, store);
    defer a.free(first);
    try std.testing.expectEqualSlices(Id, &ids, first);

    try save(a, io, tmp.dir, store, ids[1..]);
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, temp_name, .{}));
    const second = try load(a, io, tmp.dir, store);
    defer a.free(second);
    try std.testing.expectEqualSlices(Id, ids[1..], second);

    try save(a, io, tmp.dir, store, &.{});
    const empty = try load(a, io, tmp.dir, store);
    defer a.free(empty);
    try std.testing.expectEqual(@as(usize, 0), empty.len);
}

test "transaction legacy order checks size, binding, checksum, and uniqueness" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = [_]u8{1} ** 16;
    const ids = [_]Id{ [_]u8{9} ** 16, [_]u8{2} ** 16 };

    try save(a, io, tmp.dir, store, &ids);
    try std.testing.expectError(error.Corrupt, load(a, io, tmp.dir, [_]u8{2} ** 16));
    try std.testing.expectError(error.Corrupt, save(a, io, tmp.dir, store, &.{ ids[0], ids[0] }));
    const saved_len = min_len + 2 * @sizeOf(Id);
    var raw: [saved_len + 1]u8 = undefined;
    {
        const file = try tmp.dir.openFile(io, name, .{});
        defer file.close(io);
        try std.testing.expectEqual(saved_len, try file.readPositionalAll(io, &raw, 0));
    }
    raw[saved_len] = 0;
    try tmp.dir.writeFile(io, .{ .sub_path = name, .data = &raw });
    try std.testing.expectError(error.Corrupt, load(a, io, tmp.dir, store));
    try tmp.dir.writeFile(io, .{ .sub_path = name, .data = raw[0 .. saved_len - 1] });
    try std.testing.expectError(error.Corrupt, load(a, io, tmp.dir, store));

    raw[saved_len - 1] ^= 0x80;
    try tmp.dir.writeFile(io, .{ .sub_path = name, .data = raw[0..saved_len] });
    try std.testing.expectError(error.Corrupt, load(a, io, tmp.dir, store));

    raw[header_len + @sizeOf(Id) ..][0..@sizeOf(Id)].* = ids[0];
    checksum(raw[0..saved_len]);
    try tmp.dir.writeFile(io, .{ .sub_path = name, .data = raw[0..saved_len] });
    try std.testing.expectError(error.Corrupt, load(a, io, tmp.dir, store));
}

test "transaction legacy order bounds count and refuses links at live name" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = [_]u8{1} ** 16;
    var ids: [max_ids + 1]Id = @splat(@splat(0));
    for (&ids, 0..) |*id, index| std.mem.writeInt(u16, id[0..2], @intCast(index), .little);

    try std.testing.expectError(error.Corrupt, save(a, io, tmp.dir, store, &ids));
    try tmp.dir.writeFile(io, .{ .sub_path = "victim", .data = "keep" });
    try tmp.dir.symLink(io, "victim", name, .{});
    try std.testing.expectError(error.Corrupt, load(a, io, tmp.dir, store));
    try std.testing.expectError(error.Corrupt, save(a, io, tmp.dir, store, ids[0..max_ids]));
    try tmp.dir.deleteFile(io, name);

    try tmp.dir.symLink(io, "victim", temp_name, .{});
    try save(a, io, tmp.dir, store, ids[0..max_ids]);
    const loaded = try load(a, io, tmp.dir, store);
    defer a.free(loaded);
    try std.testing.expectEqualSlices(Id, ids[0..max_ids], loaded);
    const victim = try tmp.dir.openFile(io, "victim", .{});
    defer victim.close(io);
    var marker: [5]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 4), try victim.readPositionalAll(io, &marker, 0));
    try std.testing.expectEqualStrings("keep", marker[0..4]);

    try tmp.dir.hardLink(name, tmp.dir, "hardlink", io, .{});
    try std.testing.expectError(error.Corrupt, load(a, io, tmp.dir, store));
    try std.testing.expectError(error.Corrupt, save(a, io, tmp.dir, store, ids[0..max_ids]));
}
