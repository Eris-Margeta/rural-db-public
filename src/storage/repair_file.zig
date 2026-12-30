//! Physical repair of one independently expected loose transaction object.
//! The caller holds exclusive domain and region ownership throughout. Only
//! canonical paths derived from the typed address are opened. The old copy,
//! when damaged, is independently preserved before its name can change.
const std = @import("std");
const arena = @import("arena.zig");
const slots = @import("transaction_slots.zig");
const publication = @import("publish_directory.zig");
const Io = std.Io;
const Hash = arena.Hash;

pub const Result = enum { intact, missing, damaged };
pub const Step = enum { preserved, staged, verified, file_sync, rename, directory_sync, checked };
pub const Hook = struct {
    context: *anyopaque,
    visit: *const fn (*anyopaque, Step) anyerror!void,
};

const prefix = ".repair-";
const name_size = prefix.len + 2 + 68 + 1 + 32;
const scratch_size = 64 * 1024;

/// No publish happens before `.file_sync`, which runs after the stage file
/// barrier and directly before rename. `.rename` and the later steps may
/// fail after an effect. The caller treats that failure as uncertain until
/// reopen and recheck. Hook errors pass through. Hooks may refuse or observe
/// steps, and must leave the exclusively owned files and names alone.
pub fn replace(io: Io, dir: Io.Dir, hash: Hash, bytes: []const u8, old_limit: u64, hook: ?Hook) !Result {
    if (hash[0] != 0x1e or hash[1] != 0x20) return error.InvalidAddress;
    if (bytes.len > (arena.Options{}).max_blob_bytes) return error.OverBudget;
    if (!std.mem.eql(u8, &arena.blake3Multihash(bytes), &hash)) return error.AddressMismatch;

    const name = arena.hexName(hash);
    const shard = try openShard(io, dir, name[4..6]);
    defer shard.close(io);
    // Cover a shard created here or left by an interrupted earlier attempt.
    try syncDir(io, dir);

    const old = try openRegular(io, shard, &name, old_limit);
    defer if (old) |opened| opened.file.close(io);
    if (old) |opened| {
        const observed = try scan(io, opened, hash, null);
        if (std.mem.eql(u8, &observed.hash, &hash)) {
            if (opened.stat.size != bytes.len) return error.AddressMismatch;
            try slots.barrier(io, opened.file);
            try syncDir(io, shard);
            try checkPublished(io, shard, &name, hash, bytes.len, opened.stat.inode);
            try mark(hook, .checked);
            return .intact;
        }
        if (observed.redaction) return error.Redacted;
        try preserve(io, shard, &name, opened, observed.hash);
        try mark(hook, .preserved);
    }

    const stage = try createTemp(io, shard, &name, 's');
    defer stage.file.close(io);
    var renamed = false;
    defer if (!renamed) shard.deleteFile(io, &stage.name) catch {};
    try stage.file.writePositionalAll(io, bytes, 0);
    try mark(hook, .staged);
    const verified = try verifyTemp(io, shard, stage, bytes.len, hash);
    try mark(hook, .verified);
    try slots.barrier(io, stage.file);
    try assertNamed(io, shard, &stage.name, verified);
    if (old) |opened| try assertNamed(io, shard, &name, opened.stat);
    try mark(hook, .file_sync);
    if (old == null) {
        try publication.install(io, shard, &stage.name, shard, &name);
    } else {
        try shard.rename(&stage.name, shard, &name, io);
    }
    renamed = true;
    try mark(hook, .rename);
    try syncDir(io, shard);
    try mark(hook, .directory_sync);
    try checkPublished(io, shard, &name, hash, bytes.len, verified.inode);
    try mark(hook, .checked);
    return if (old == null) .missing else .damaged;
}

fn mark(hook: ?Hook, step: Step) !void {
    if (hook) |h| try h.visit(h.context, step);
}

fn openShard(io: Io, dir: Io.Dir, name: []const u8) !Io.Dir {
    return dir.openDir(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => blk: {
            dir.createDir(io, name, .fromMode(0o700)) catch |create_err| switch (create_err) {
                error.PathAlreadyExists => {},
                else => return create_err,
            };
            break :blk dir.openDir(io, name, .{ .follow_symlinks = false }) catch |open_err| switch (open_err) {
                error.SymLinkLoop, error.NotDir => return error.UnsafePath,
                else => return open_err,
            };
        },
        error.SymLinkLoop, error.NotDir => error.UnsafePath,
        else => err,
    };
}

fn syncDir(io: Io, dir: Io.Dir) !void {
    const fd = try dir.openFile(io, ".", .{ .allow_directory = true, .follow_symlinks = false });
    defer fd.close(io);
    try slots.barrier(io, fd);
}

const Opened = struct { file: Io.File, stat: Io.File.Stat };

fn openRegular(io: Io, dir: Io.Dir, name: []const u8, limit: u64) !?Opened {
    const expected = dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    if (!regular(expected)) return error.UnsafePath;
    if (expected.size > limit) return error.OverBudget;
    const file = dir.openFile(io, name, .{ .allow_directory = false, .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound, error.SymLinkLoop, error.IsDir => return error.PathChanged,
        else => return err,
    };
    errdefer file.close(io);
    const actual = try file.stat(io);
    if (!same(expected, actual)) return error.PathChanged;
    return .{ .file = file, .stat = actual };
}

fn regular(stat: Io.File.Stat) bool {
    return stat.kind == .file and stat.nlink == 1;
}

fn same(expected: Io.File.Stat, actual: Io.File.Stat) bool {
    return regular(actual) and expected.inode == actual.inode and expected.size == actual.size and
        std.meta.eql(expected.mtime, actual.mtime) and std.meta.eql(expected.ctime, actual.ctime);
}

fn assertNamed(io: Io, dir: Io.Dir, name: []const u8, expected: Io.File.Stat) !void {
    const actual = dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return error.PathChanged,
        else => return err,
    };
    if (!same(expected, actual)) return error.PathChanged;
}

const Scan = struct { hash: Hash, redaction: bool };

fn scan(io: Io, opened: Opened, expected_address: Hash, copy: ?Io.File) !Scan {
    var digest = std.crypto.hash.Blake3.init(.{});
    var scratch: [scratch_size]u8 = undefined;
    var offset: u64 = 0;
    var redaction = false;
    while (offset < opened.stat.size) {
        const chunk = scratch[0..@intCast(@min(scratch.len, opened.stat.size - offset))];
        if (try opened.file.readPositionalAll(io, chunk, offset) != chunk.len) return error.PathChanged;
        if (offset == 0) {
            // Treat a damaged marker as redaction evidence as well. A raw
            // blob with similar bytes still wins by its exact content hash.
            redaction = std.mem.startsWith(u8, chunk, "RGRV0002") or
                (chunk.len >= 50 and std.mem.eql(u8, chunk[16..50], &expected_address));
        }
        digest.update(chunk);
        if (copy) |file| try file.writePositionalAll(io, chunk, offset);
        offset += chunk.len;
    }
    if (try opened.file.readPositionalAll(io, scratch[0..1], offset) != 0 or
        !same(opened.stat, try opened.file.stat(io))) return error.PathChanged;
    var hash: Hash = undefined;
    hash[0..2].* = .{ 0x1e, 0x20 };
    digest.final(hash[2..]);
    return .{ .hash = hash, .redaction = redaction };
}

const Temp = struct { name: [name_size]u8, file: Io.File };

fn createTemp(io: Io, dir: Io.Dir, base: *const [68]u8, kind: u8) !Temp {
    for (0..8) |_| {
        var nonce: [16]u8 = undefined;
        try io.randomSecure(&nonce);
        const name = prefix.* ++ [2]u8{ kind, '-' } ++ base.* ++ "-".* ++ std.fmt.bytesToHex(nonce, .lower);
        const file = dir.createFile(io, &name, .{ .exclusive = true, .truncate = false, .read = true, .permissions = .fromMode(0o600) }) catch |err| switch (err) {
            error.PathAlreadyExists => continue,
            else => return err,
        };
        return .{ .name = name, .file = file };
    }
    return error.TemporaryNameUnavailable;
}

fn verifyTemp(io: Io, dir: Io.Dir, tmp: Temp, len: u64, hash: Hash) !Io.File.Stat {
    const stat = try tmp.file.stat(io);
    if (!regular(stat) or stat.size != len) return error.PathChanged;
    const observed = try scan(io, .{ .file = tmp.file, .stat = stat }, hash, null);
    if (!std.mem.eql(u8, &observed.hash, &hash)) return error.AddressMismatch;
    try assertNamed(io, dir, &tmp.name, stat);
    return stat;
}

fn preserve(io: Io, dir: Io.Dir, base: *const [68]u8, old: Opened, hash: Hash) !void {
    const evidence = try createTemp(io, dir, base, 'p');
    defer evidence.file.close(io);
    var promoted = false;
    defer if (!promoted) dir.deleteFile(io, &evidence.name) catch {};
    const copied = try scan(io, old, hash, evidence.file);
    if (!std.mem.eql(u8, &copied.hash, &hash)) return error.PathChanged;
    _ = try verifyTemp(io, dir, evidence, old.stat.size, hash);
    try slots.barrier(io, evidence.file);
    // A crash during copying may leave a temporary file. Publish the evidence
    // name only after the independently verified copy is fully synced.
    var quarantine = evidence.name;
    quarantine[prefix.len] = 'q';
    try publication.install(io, dir, &evidence.name, dir, &quarantine);
    promoted = true;
    try syncDir(io, dir);
}

fn checkPublished(io: Io, dir: Io.Dir, name: []const u8, hash: Hash, len: u64, inode: Io.File.INode) !void {
    const opened = (try openRegular(io, dir, name, len)) orelse return error.PathChanged;
    defer opened.file.close(io);
    if (opened.stat.inode != inode or opened.stat.size != len) return error.PathChanged;
    const checked = try scan(io, opened, hash, null);
    if (!std.mem.eql(u8, &checked.hash, &hash)) return error.AddressMismatch;
    try assertNamed(io, dir, name, opened.stat);
}

const testing = std.testing;
const test_io = testing.io;
const good = "independently verified replacement";
const bad = "the original damaged bytes";

const Trace = struct {
    steps: [8]Step = undefined,
    len: usize = 0,
    fail_at: ?Step = null,

    fn hook(self: *Trace) Hook {
        return .{ .context = self, .visit = visit };
    }

    fn visit(context: *anyopaque, step: Step) !void {
        const self: *Trace = @ptrCast(@alignCast(context));
        if (self.len == self.steps.len) return error.UnexpectedStep;
        self.steps[self.len] = step;
        self.len += 1;
        if (self.fail_at == step) return error.PlantedRepairFailure;
    }

    fn expect(self: *const Trace, expected: []const Step) !void {
        try testing.expectEqualSlices(Step, expected, self.steps[0..self.len]);
    }
};

fn expectBytes(dir: Io.Dir, name: []const u8, want: []const u8) !void {
    const opened = (try openRegular(test_io, dir, name, want.len)) orelse return error.MissingTestFile;
    defer opened.file.close(test_io);
    const actual = try testing.allocator.alloc(u8, want.len + 1);
    defer testing.allocator.free(actual);
    const got = try opened.file.readPositionalAll(test_io, actual, 0);
    try testing.expectEqualSlices(u8, want, actual[0..got]);
}

fn quarantineCount(shard: Io.Dir, want: []const u8) !usize {
    var count: usize = 0;
    var entries = shard.iterate();
    while (try entries.next(test_io)) |entry| {
        try testing.expect(!std.mem.startsWith(u8, entry.name, ".repair-s-"));
        try testing.expect(!std.mem.startsWith(u8, entry.name, ".repair-p-"));
        if (!std.mem.startsWith(u8, entry.name, ".repair-q-")) continue;
        try expectBytes(shard, entry.name, want);
        count += 1;
    }
    return count;
}

test "custody repair file missing and intact paths validate bytes and durability" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = try testing.allocator.alloc(u8, scratch_size + 27);
    defer testing.allocator.free(bytes);
    @memset(bytes, 51);
    bytes[scratch_size] = 62;
    const hash = arena.blake3Multihash(bytes);
    const name = arena.hexName(hash);
    var trace: Trace = .{};
    try testing.expectEqual(Result.missing, try replace(test_io, tmp.dir, hash, bytes, 0, trace.hook()));
    try trace.expect(&.{ .staged, .verified, .file_sync, .rename, .directory_sync, .checked });
    const shard = try tmp.dir.openDir(test_io, name[4..6], .{ .iterate = true });
    defer shard.close(test_io);
    try expectBytes(shard, &name, bytes);
    const before = try shard.statFile(test_io, &name, .{});
    trace = .{};
    try testing.expectEqual(Result.intact, try replace(test_io, tmp.dir, hash, bytes, bytes.len, trace.hook()));
    try trace.expect(&.{.checked});
    try testing.expectEqual(before.inode, (try shard.statFile(test_io, &name, .{})).inode);
    try testing.expectEqual(0, try quarantineCount(shard, ""));
}

test "custody repair file preserves independent evidence before prepublication refusal and replacement" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const hash = arena.blake3Multihash(good);
    const name = arena.hexName(hash);
    try tmp.dir.createDir(test_io, name[4..6], .fromMode(0o700));
    const shard = try tmp.dir.openDir(test_io, name[4..6], .{ .iterate = true });
    defer shard.close(test_io);
    try shard.writeFile(test_io, .{ .sub_path = &name, .data = bad });
    const original = try shard.statFile(test_io, &name, .{});

    var trace: Trace = .{ .fail_at = .file_sync };
    try testing.expectError(error.PlantedRepairFailure, replace(test_io, tmp.dir, hash, good, bad.len, trace.hook()));
    try trace.expect(&.{ .preserved, .staged, .verified, .file_sync });
    try expectBytes(shard, &name, bad);
    try testing.expectEqual(original.inode, (try shard.statFile(test_io, &name, .{})).inode);
    try testing.expectEqual(1, try quarantineCount(shard, bad));
    // Both names remained readable with a single link, so evidence cannot
    // be a hard link to either the old live inode or the replacement.
    trace = .{};
    try testing.expectEqual(Result.damaged, try replace(test_io, tmp.dir, hash, good, bad.len, trace.hook()));
    try trace.expect(&.{ .preserved, .staged, .verified, .file_sync, .rename, .directory_sync, .checked });
    try expectBytes(shard, &name, good);
    try testing.expectEqual(2, try quarantineCount(shard, bad));
}

test "custody repair file preserves evidence across interruption immediately after rename" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const hash = arena.blake3Multihash(good);
    const name = arena.hexName(hash);
    try tmp.dir.createDir(test_io, name[4..6], .fromMode(0o700));
    const shard = try tmp.dir.openDir(test_io, name[4..6], .{ .iterate = true });
    defer shard.close(test_io);
    try shard.writeFile(test_io, .{ .sub_path = &name, .data = bad });
    var trace: Trace = .{ .fail_at = .rename };
    try testing.expectError(error.PlantedRepairFailure, replace(test_io, tmp.dir, hash, good, bad.len, trace.hook()));
    try trace.expect(&.{ .preserved, .staged, .verified, .file_sync, .rename });
    try expectBytes(shard, &name, good);
    try testing.expectEqual(1, try quarantineCount(shard, bad));
    try testing.expectEqual(Result.intact, try replace(test_io, tmp.dir, hash, good, good.len, null));
    try testing.expectEqual(1, try quarantineCount(shard, bad));
}

test "custody repair file refuses budget excess aliases and redaction evidence before publishing" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const hash = arena.blake3Multihash(good);
    const name = arena.hexName(hash);
    try testing.expectError(error.AddressMismatch, replace(test_io, tmp.dir, hash, bad, bad.len, null));
    try tmp.dir.createDir(test_io, "other", .fromMode(0o700));
    try tmp.dir.symLink(test_io, "other", name[4..6], .{ .is_directory = true });
    try testing.expectError(error.UnsafePath, replace(test_io, tmp.dir, hash, good, bad.len, null));
    try tmp.dir.deleteFile(test_io, name[4..6]);
    try tmp.dir.createDir(test_io, name[4..6], .fromMode(0o700));
    const shard = try tmp.dir.openDir(test_io, name[4..6], .{ .iterate = true });
    defer shard.close(test_io);
    try shard.writeFile(test_io, .{ .sub_path = "alias", .data = bad });
    try shard.symLink(test_io, "alias", &name, .{});
    try testing.expectError(error.UnsafePath, replace(test_io, tmp.dir, hash, good, bad.len, null));
    try shard.deleteFile(test_io, &name);
    try shard.hardLink("alias", shard, &name, test_io, .{});
    try testing.expectError(error.UnsafePath, replace(test_io, tmp.dir, hash, good, bad.len, null));
    try shard.deleteFile(test_io, "alias");
    try testing.expectError(error.OverBudget, replace(test_io, tmp.dir, hash, good, bad.len - 1, null));
    try expectBytes(shard, &name, bad);

    const redaction = try arena.metadata.encodeRedaction(testing.allocator, .{ .address = hash, .ciphertext = arena.blake3Multihash(bad) });
    defer testing.allocator.free(redaction);
    try shard.writeFile(test_io, .{ .sub_path = &name, .data = redaction });
    try testing.expectError(error.Redacted, replace(test_io, tmp.dir, hash, good, redaction.len, null));
    try expectBytes(shard, &name, redaction);
    redaction[0] ^= 1;
    try shard.writeFile(test_io, .{ .sub_path = &name, .data = redaction });
    try testing.expectError(error.Redacted, replace(test_io, tmp.dir, hash, good, redaction.len, null));
    try expectBytes(shard, &name, redaction);
    try testing.expectEqual(0, try quarantineCount(shard, ""));
}
