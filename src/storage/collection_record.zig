//! Private publication record for transaction collection. The caller holds
//! the exclusive transaction LOCK while reading, confirming or replacing it.
const std = @import("std");
const slots = @import("transaction_slots.zig");
const Io = std.Io;
const Blake3 = std.crypto.hash.Blake3;

pub const Phase = enum(u8) { offered = 1, decided = 2, completed = 3, voided = 4, preserved = 5, reconciled = 6 };
pub const Record = struct { phase: Phase, digest: [32]u8 };
pub const Step = enum { file_sync, rename, directory_sync };
pub const Hook = struct { context: *anyopaque, visit: *const fn (*anyopaque, Step) anyerror!void };

const name = "TXN-COLLECT";
const magic = "RUTXCLCT";
const version: u16 = 1;
const phase_offset = magic.len + @sizeOf(u16);
const digest_offset = phase_offset + @sizeOf(u8);
const body_len = digest_offset + 32;
const record_len = body_len + Blake3.digest_length;

fn checksum(bytes: *[record_len]u8) void {
    Blake3.hash(bytes[0..body_len], bytes[body_len..], .{});
}

fn encode(record: Record) [record_len]u8 {
    var bytes: [record_len]u8 = undefined;
    bytes[0..magic.len].* = magic.*;
    std.mem.writeInt(u16, bytes[magic.len..][0..2], version, .little);
    bytes[phase_offset] = @intFromEnum(record.phase);
    bytes[digest_offset..body_len].* = record.digest;
    checksum(&bytes);
    return bytes;
}

fn decode(bytes: *const [record_len]u8) !Record {
    if (!std.mem.eql(u8, bytes[0..magic.len], magic)) return error.Corrupt;
    var expected: [Blake3.digest_length]u8 = undefined;
    Blake3.hash(bytes[0..body_len], &expected, .{});
    if (!std.mem.eql(u8, bytes[body_len..], &expected)) return error.Corrupt;
    if (std.mem.readInt(u16, bytes[magic.len..][0..2], .little) != version) return error.UnsupportedFormat;
    const phase = std.enums.fromInt(Phase, bytes[phase_offset]) orelse return error.Corrupt;
    return .{ .phase = phase, .digest = bytes[digest_offset..body_len].* };
}

fn validFile(stat: Io.File.Stat) bool {
    return stat.kind == .file and stat.size == record_len and stat.nlink == 1;
}

fn open(io: Io, dir: Io.Dir) !?Io.File {
    // Refuse special files before open. The directory is private and locked.
    const expected = dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    if (!validFile(expected)) return error.Corrupt;
    const file = dir.openFile(io, name, .{ .allow_directory = false, .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound, error.SymLinkLoop, error.IsDir => return error.Corrupt,
        else => return err,
    };
    errdefer file.close(io);
    const opened = try file.stat(io);
    if (!validFile(opened) or opened.inode != expected.inode) return error.Corrupt;
    return file;
}

fn read(io: Io, file: Io.File) !Record {
    var bytes: [record_len + 1]u8 = undefined;
    if (try file.readPositionalAll(io, &bytes, 0) != record_len) return error.Corrupt;
    return decode(bytes[0..record_len]);
}

pub fn load(io: Io, dir: Io.Dir) !?Record {
    const file = (try open(io, dir)) orelse return null;
    defer file.close(io);
    return try read(io, file);
}

fn syncDirectory(io: Io, dir: Io.Dir) !void {
    const fd = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer fd.close(io);
    try slots.barrier(io, fd);
}

fn visit(hook: ?Hook, step: Step) !void {
    if (hook) |h| try h.visit(h.context, step);
}

/// The caller verifies the intended transition before replacement. A failure
/// after rename may already have published this record. Resolve it by load
/// and confirm, under the exclusive lock, before acting on that decision.
pub fn save(io: Io, dir: Io.Dir, record: Record, hook: ?Hook) !void {
    var staged = try dir.createFileAtomic(io, name, .{ .replace = true, .permissions = .fromMode(0o600) });
    defer {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        staged.deinit(io);
    }
    const bytes = encode(record);
    try staged.file.writePositionalAll(io, &bytes, 0);
    try slots.barrier(io, staged.file);
    try visit(hook, .file_sync);
    try staged.replace(io);
    try visit(hook, .rename);
    try syncDirectory(io, dir);
    try visit(hook, .directory_sync);
}

/// Establish durability of the exact selected record after a lost result.
pub fn confirm(io: Io, dir: Io.Dir, expected: Record) !void {
    const file = (try open(io, dir)) orelse return error.CollectionMismatch;
    defer file.close(io);
    if (!std.meta.eql(try read(io, file), expected)) return error.CollectionMismatch;
    try slots.barrier(io, file);
    try syncDirectory(io, dir);
}

/// Admission of an ordinary writer voids a proposal and fences on an
/// unfinished decision. Only the collection coordinator may finish it.
pub fn admit(io: Io, dir: Io.Dir) !void {
    const record = (try load(io, dir)) orelse return;
    switch (record.phase) {
        .offered => try save(io, dir, .{ .phase = .voided, .digest = record.digest }, null),
        .decided => return error.CollectionPending,
        .completed, .voided, .preserved, .reconciled => try confirm(io, dir, record),
    }
}

const testing = std.testing;
const test_io = testing.io;
const offer: Record = .{ .phase = .offered, .digest = @splat(1) };
const decision: Record = .{ .phase = .decided, .digest = offer.digest };
const completion: Record = .{ .phase = .completed, .digest = offer.digest };
const voided: Record = .{ .phase = .voided, .digest = offer.digest };

test "RU-10 collection ordinary admission voids an offer and blocks a decision" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testing.expectEqual(null, try load(test_io, tmp.dir));
    try testing.expectError(error.CollectionMismatch, confirm(test_io, tmp.dir, offer));
    try admit(test_io, tmp.dir);
    try testing.expectEqual(null, try load(test_io, tmp.dir));

    try save(test_io, tmp.dir, offer, null);
    try confirm(test_io, tmp.dir, offer);
    try admit(test_io, tmp.dir);
    try testing.expectEqual(voided, (try load(test_io, tmp.dir)).?);
    try testing.expectError(error.CollectionMismatch, confirm(test_io, tmp.dir, offer));
    try admit(test_io, tmp.dir);
    try testing.expectEqual(voided, (try load(test_io, tmp.dir)).?);

    try save(test_io, tmp.dir, decision, null);
    try testing.expectError(error.CollectionPending, admit(test_io, tmp.dir));
    try testing.expectEqual(decision, (try load(test_io, tmp.dir)).?);

    try save(test_io, tmp.dir, completion, null);
    try admit(test_io, tmp.dir);
    try testing.expectEqual(completion, (try load(test_io, tmp.dir)).?);
    try testing.expectError(error.CollectionMismatch, confirm(test_io, tmp.dir, .{ .phase = .completed, .digest = @splat(2) }));
}

test "RU-10 collection publication cut leaves exactly its predecessor or successor" {
    const Fault = struct {
        dir: Io.Dir,
        at: Step,
        visits: usize = 0,

        fn visit(ctx: *anyopaque, step: Step) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            try testing.expectEqual(self.visits, @as(usize, @intFromEnum(step)));
            self.visits += 1;
            const selected = (try load(test_io, self.dir)).?;
            try testing.expectEqual(if (step == .file_sync) offer else decision, selected);
            if (self.at == step) return error.InjectedCut;
        }
    };
    for (std.enums.values(Step)) |step| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        try save(test_io, tmp.dir, offer, null);
        var fault: Fault = .{ .dir = tmp.dir, .at = step };
        try testing.expectError(error.InjectedCut, save(test_io, tmp.dir, decision, .{ .context = &fault, .visit = Fault.visit }));
        try testing.expectEqual(@as(usize, @intFromEnum(step)) + 1, fault.visits);
        if (step == .file_sync) {
            try confirm(test_io, tmp.dir, offer);
            try admit(test_io, tmp.dir);
            try testing.expectEqual(voided, (try load(test_io, tmp.dir)).?);
        } else {
            try confirm(test_io, tmp.dir, decision);
            try testing.expectError(error.CollectionPending, admit(test_io, tmp.dir));
        }
    }
}

test "RU-10 collection damaged, unsupported, or noncanonical bytes fail closed" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const original = encode(decision);
    for (0..original.len) |at| {
        var bytes = original;
        bytes[at] ^= 0x80;
        try tmp.dir.writeFile(test_io, .{ .sub_path = name, .data = &bytes });
        try testing.expectError(error.Corrupt, load(test_io, tmp.dir));
    }
    var bytes = original;
    bytes[phase_offset] = 0;
    checksum(&bytes);
    try tmp.dir.writeFile(test_io, .{ .sub_path = name, .data = &bytes });
    try testing.expectError(error.Corrupt, admit(test_io, tmp.dir));

    bytes = original;
    std.mem.writeInt(u16, bytes[magic.len..][0..2], version + 1, .little);
    checksum(&bytes);
    try tmp.dir.writeFile(test_io, .{ .sub_path = name, .data = &bytes });
    try testing.expectError(error.UnsupportedFormat, load(test_io, tmp.dir));

    try tmp.dir.writeFile(test_io, .{ .sub_path = name, .data = original[0 .. record_len - 1] });
    try testing.expectError(error.Corrupt, load(test_io, tmp.dir));
    try tmp.dir.writeFile(test_io, .{ .sub_path = name, .data = &(original ++ [_]u8{0}) });
    try testing.expectError(error.Corrupt, load(test_io, tmp.dir));
}

test "RU-10 collection rejects links and other nonregular records" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try save(test_io, tmp.dir, decision, null);
    try tmp.dir.hardLink(name, tmp.dir, "extra", test_io, .{});
    try testing.expectError(error.Corrupt, load(test_io, tmp.dir));
    try tmp.dir.deleteFile(test_io, name);
    try tmp.dir.symLink(test_io, "extra", name, .{});
    try testing.expectError(error.Corrupt, load(test_io, tmp.dir));
    try tmp.dir.deleteFile(test_io, name);
    try tmp.dir.symLink(test_io, "missing", name, .{});
    try testing.expectError(error.Corrupt, load(test_io, tmp.dir));
    try tmp.dir.deleteFile(test_io, name);
    try tmp.dir.createDir(test_io, name, .default_dir);
    try testing.expectError(error.Corrupt, load(test_io, tmp.dir));
}
