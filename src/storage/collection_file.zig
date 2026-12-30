//! Physical removal of one verified loose transaction object. The caller
//! holds the exclusive domain lock and supplies a durable collection
//! decision before calling remove. This module owns no journal or policy.
const std = @import("std");
const arena = @import("arena.zig");
const slots = @import("transaction_slots.zig");
const Io = std.Io;

pub const Candidate = struct { address: arena.Hash, length: u64 };
pub const Identity = struct { inode: u64, mtime: i128, ctime: i128 };
pub const Step = enum { before_unlink, unlinked, directory_sync };
pub const Hook = struct {
    context: *anyopaque,
    visit: *const fn (*anyopaque, Step) anyerror!void,
};

const scratch_size = 64 * 1024;

pub fn inspect(io: Io, arena_dir: Io.Dir, candidate: Candidate) !?Identity {
    const name = try candidateName(candidate);
    const shard = try openShard(io, arena_dir, name[4..6]);
    defer shard.dir.close(io);
    const opened = (try openRegular(io, shard.dir, &name, candidate.length)) orelse {
        try shard.assertNamed(io, arena_dir, name[4..6]);
        return null;
    };
    defer opened.file.close(io);
    try verify(io, shard.dir, &name, opened, candidate);
    try shard.assertNamed(io, arena_dir, name[4..6]);
    return opened.identity;
}

/// The pre-unlink hook rechecks live policy without changing the exclusively
/// owned paths. An error after unlink is uncertain until a retry confirms
/// absence and syncs the still-present canonical shard.
pub fn remove(io: Io, arena_dir: Io.Dir, candidate: Candidate, identity: Identity, hook: Hook) !void {
    const name = try candidateName(candidate);
    const shard = try openShard(io, arena_dir, name[4..6]);
    defer shard.dir.close(io);

    if (try openRegular(io, shard.dir, &name, candidate.length)) |opened| {
        defer opened.file.close(io);
        if (!std.meta.eql(identity, opened.identity)) return error.PathChanged;
        try verify(io, shard.dir, &name, opened, candidate);
        try shard.assertNamed(io, arena_dir, name[4..6]);
        try hook.visit(hook.context, .before_unlink);
        try shard.assertNamed(io, arena_dir, name[4..6]);
        // Check the current entry first. Linux can report a deleted
        // descriptor name for the old inode after a replacement.
        try assertNamed(io, shard.dir, &name, identity, candidate.length);
        try assertBasename(opened.file, io, &name);
        try shard.dir.deleteFile(io, &name);
        try hook.visit(hook.context, .unlinked);
    }

    try syncAbsent(io, arena_dir, shard, &name);
    try hook.visit(hook.context, .directory_sync);
}

/// Non-destructive recovery after permission to unlink has expired.
pub fn confirmAbsent(io: Io, arena_dir: Io.Dir, candidate: Candidate) !void {
    const name = try candidateName(candidate);
    const shard = try openShard(io, arena_dir, name[4..6]);
    defer shard.dir.close(io);
    try syncAbsent(io, arena_dir, shard, &name);
}

fn syncAbsent(io: Io, arena_dir: Io.Dir, shard: Shard, name: *const [68]u8) !void {
    try shard.assertNamed(io, arena_dir, name[4..6]);
    const directory = try shard.dir.openFile(io, ".", .{ .allow_directory = true, .follow_symlinks = false });
    defer directory.close(io);
    try slots.barrier(io, directory);
    try shard.assertNamed(io, arena_dir, name[4..6]);
    if (try statNamed(io, shard.dir, name) != null) return error.PathChanged;
}

fn candidateName(candidate: Candidate) ![68]u8 {
    if (candidate.address[0] != 0x1e or candidate.address[1] != 0x20) return error.InvalidAddress;
    if (candidate.length > (arena.Options{}).max_blob_bytes) return error.OverBudget;
    return arena.hexName(candidate.address);
}

const Shard = struct {
    dir: Io.Dir,
    inode: Io.File.INode,

    fn assertNamed(self: Shard, io: Io, parent: Io.Dir, name: []const u8) !void {
        const stat = (try statNamed(io, parent, name)) orelse return error.PathChanged;
        if (stat.kind != .directory or stat.inode != self.inode) return error.PathChanged;
        try assertBasename(self.dir, io, name);
    }
};

fn openShard(io: Io, dir: Io.Dir, name: []const u8) !Shard {
    const shard = dir.openDir(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return error.MissingShard,
        error.SymLinkLoop, error.NotDir => return error.UnsafePath,
        else => return err,
    };
    errdefer shard.close(io);
    const stat = try shard.stat(io);
    if (stat.kind != .directory) return error.UnsafePath;
    try assertBasename(shard, io, name);
    return .{ .dir = shard, .inode = stat.inode };
}

// A derived lowercase spelling alone is insufficient on a case-insensitive
// filesystem. Check the actual final component of the opened descriptor.
fn assertBasename(handle: anytype, io: Io, name: []const u8) !void {
    var path: [std.fs.max_path_bytes]u8 = undefined;
    const len = try handle.realPath(io, &path);
    if (!std.mem.eql(u8, std.fs.path.basename(path[0..len]), name)) return error.UnsafePath;
}

fn statNamed(io: Io, dir: Io.Dir, name: []const u8) !?Io.File.Stat {
    return dir.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
}

fn identify(stat: Io.File.Stat) Identity {
    return .{
        .inode = stat.inode,
        .mtime = stat.mtime.nanoseconds,
        .ctime = stat.ctime.nanoseconds,
    };
}

fn regular(stat: Io.File.Stat) bool {
    return stat.kind == .file and stat.nlink == 1;
}

const Opened = struct {
    file: Io.File,
    identity: Identity,
};

fn openRegular(io: Io, dir: Io.Dir, name: []const u8, length: u64) !?Opened {
    const expected = (try statNamed(io, dir, name)) orelse return null;
    if (!regular(expected)) return error.UnsafePath;
    if (expected.size != length) return error.AddressMismatch;
    const file = dir.openFile(io, name, .{ .allow_directory = false, .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound, error.SymLinkLoop, error.IsDir => return error.PathChanged,
        else => return err,
    };
    errdefer file.close(io);
    const actual = try file.stat(io);
    const identity = identify(expected);
    if (!matches(actual, identity, length)) return error.PathChanged;
    try assertBasename(file, io, name);
    return .{ .file = file, .identity = identity };
}

fn matches(stat: Io.File.Stat, identity: Identity, length: u64) bool {
    return regular(stat) and stat.size == length and std.meta.eql(identify(stat), identity);
}

fn assertNamed(io: Io, dir: Io.Dir, name: []const u8, identity: Identity, length: u64) !void {
    const stat = (try statNamed(io, dir, name)) orelse return error.PathChanged;
    if (!matches(stat, identity, length)) return error.PathChanged;
}

fn verify(io: Io, dir: Io.Dir, name: []const u8, opened: Opened, candidate: Candidate) !void {
    var hash = std.crypto.hash.Blake3.init(.{});
    var scratch: [scratch_size]u8 = undefined;
    var at: u64 = 0;
    while (at < candidate.length) {
        const chunk = scratch[0..@intCast(@min(scratch.len, candidate.length - at))];
        if (try opened.file.readPositionalAll(io, chunk, at) != chunk.len) return error.PathChanged;
        hash.update(chunk);
        at += chunk.len;
    }
    if (try opened.file.readPositionalAll(io, scratch[0..1], at) != 0 or
        !matches(try opened.file.stat(io), opened.identity, candidate.length)) return error.PathChanged;
    var address: arena.Hash = undefined;
    address[0..2].* = .{ 0x1e, 0x20 };
    hash.final(address[2..]);
    if (!std.meta.eql(candidate.address, address)) return error.AddressMismatch;
    try assertNamed(io, dir, name, opened.identity, candidate.length);
}

const e = std.testing;
const test_io = e.io;

const Trace = struct {
    steps: [3]Step = undefined,
    len: usize = 0,
    fail: ?Step = null,
    replace: ?struct { shard: Io.Dir, name: [68]u8 } = null,

    fn hook(self: *Trace) Hook {
        return .{ .context = self, .visit = visit };
    }

    fn visit(context: *anyopaque, step: Step) !void {
        const self: *Trace = @ptrCast(@alignCast(context));
        if (self.len == self.steps.len) return error.ExtraStep;
        self.steps[self.len] = step;
        self.len += 1;
        if (self.fail == step) return error.Injected;
        if (step == .before_unlink) if (self.replace) |staged|
            try staged.shard.rename("replacement", staged.shard, &staged.name, test_io);
    }

    fn expect(self: *const Trace, steps: []const Step) !void {
        try e.expectEqualSlices(Step, steps, self.steps[0..self.len]);
    }
};

fn makeShard(dir: Io.Dir, name: [68]u8) !Io.Dir {
    try dir.createDir(test_io, name[4..6], .fromMode(0o700));
    return dir.openDir(test_io, name[4..6], .{ .follow_symlinks = false });
}

test "RU-10 collection verifies streaming bytes and confirms durable removal after interrupted unlink" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const bytes: [scratch_size + 27]u8 = @splat(22);
    const candidate: Candidate = .{ .address = arena.blake3Multihash(&bytes), .length = bytes.len };
    const name = arena.hexName(candidate.address);
    const shard = try makeShard(tmp.dir, name);
    defer shard.close(test_io);
    try e.expectEqual(null, try inspect(test_io, tmp.dir, candidate));
    try shard.writeFile(test_io, .{ .sub_path = &name, .data = &bytes });
    const identity = (try inspect(test_io, tmp.dir, candidate)).?;

    var trace: Trace = .{ .fail = .before_unlink };
    try e.expectError(error.Injected, remove(test_io, tmp.dir, candidate, identity, trace.hook()));
    try trace.expect(&.{.before_unlink});
    try e.expectEqual(identity, (try inspect(test_io, tmp.dir, candidate)).?);

    trace = .{ .fail = .unlinked };
    try e.expectError(error.Injected, remove(test_io, tmp.dir, candidate, identity, trace.hook()));
    try trace.expect(&.{ .before_unlink, .unlinked });
    try e.expectEqual(null, try inspect(test_io, tmp.dir, candidate));

    trace = .{};
    try remove(test_io, tmp.dir, candidate, identity, trace.hook());
    try trace.expect(&.{.directory_sync});
    try e.expectEqual(null, try inspect(test_io, tmp.dir, candidate));

    try shard.writeFile(test_io, .{ .sub_path = &name, .data = &bytes });
    const fresh = (try inspect(test_io, tmp.dir, candidate)).?;
    trace = .{ .fail = .directory_sync };
    try e.expectError(error.Injected, remove(test_io, tmp.dir, candidate, fresh, trace.hook()));
    try trace.expect(&.{ .before_unlink, .unlinked, .directory_sync });
    try e.expectEqual(null, try inspect(test_io, tmp.dir, candidate));
}

test "RU-10 collection refuses changed timestamps damage and a byte-identical republication at the hook" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = "previously verified";
    const candidate: Candidate = .{ .address = arena.blake3Multihash(bytes), .length = bytes.len };
    const name = arena.hexName(candidate.address);
    const shard = try makeShard(tmp.dir, name);
    defer shard.close(test_io);
    try shard.writeFile(test_io, .{ .sub_path = &name, .data = bytes });
    const identity = (try inspect(test_io, tmp.dir, candidate)).?;
    var different = identity;
    different.ctime += 1;
    var trace: Trace = .{};
    try e.expectError(error.PathChanged, remove(test_io, tmp.dir, candidate, different, trace.hook()));
    try trace.expect(&.{});

    // Even if the decision's identity matched the damaged file, removal
    // must independently verify its address.
    try shard.writeFile(test_io, .{ .sub_path = &name, .data = "failed verification" });
    try e.expectError(error.AddressMismatch, inspect(test_io, tmp.dir, candidate));
    const damaged = identify((try statNamed(test_io, shard, &name)).?);
    try e.expectError(error.AddressMismatch, remove(test_io, tmp.dir, candidate, damaged, trace.hook()));
    try trace.expect(&.{});

    try shard.writeFile(test_io, .{ .sub_path = &name, .data = bytes });
    const restored = (try inspect(test_io, tmp.dir, candidate)).?;
    try shard.writeFile(test_io, .{ .sub_path = "replacement", .data = bytes });
    trace.replace = .{ .shard = shard, .name = name };
    try e.expectError(error.PathChanged, remove(test_io, tmp.dir, candidate, restored, trace.hook()));
    try trace.expect(&.{.before_unlink});
    try e.expect(restored.inode != (try inspect(test_io, tmp.dir, candidate)).?.inode);
}

test "RU-10 collection refuses missing shards aliases and noncanonical loose names" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = "canonical bytes";
    const candidate: Candidate = .{ .address = arena.blake3Multihash(bytes), .length = bytes.len };
    const name = arena.hexName(candidate.address);
    try e.expectError(error.MissingShard, inspect(test_io, tmp.dir, candidate));
    var trace: Trace = .{};
    try e.expectError(error.MissingShard, remove(test_io, tmp.dir, candidate, .{ .inode = 0, .mtime = 0, .ctime = 0 }, trace.hook()));
    try trace.expect(&.{});

    try tmp.dir.createDir(test_io, "other", .fromMode(0o700));
    try tmp.dir.symLink(test_io, "other", name[4..6], .{ .is_directory = true });
    try e.expectError(error.UnsafePath, inspect(test_io, tmp.dir, candidate));
    try tmp.dir.deleteFile(test_io, name[4..6]);

    const shard = try makeShard(tmp.dir, name);
    defer shard.close(test_io);
    try shard.writeFile(test_io, .{ .sub_path = "alias", .data = bytes });
    try shard.symLink(test_io, "alias", &name, .{});
    try e.expectError(error.UnsafePath, inspect(test_io, tmp.dir, candidate));
    try shard.deleteFile(test_io, &name);
    try shard.hardLink("alias", shard, &name, test_io, .{});
    try e.expectError(error.UnsafePath, inspect(test_io, tmp.dir, candidate));
    try shard.deleteFile(test_io, &name);
    try shard.createDir(test_io, &name, .fromMode(0o700));
    try e.expectError(error.UnsafePath, inspect(test_io, tmp.dir, candidate));
    try shard.deleteDir(test_io, &name);

    var uppercase = name;
    for (&uppercase) |*c| c.* = std.ascii.toUpper(c.*);
    try e.expect(!std.mem.eql(u8, &name, &uppercase));
    try shard.writeFile(test_io, .{ .sub_path = &uppercase, .data = bytes });
    if (try statNamed(test_io, shard, &name) != null) {
        try e.expectError(error.UnsafePath, inspect(test_io, tmp.dir, candidate));
    } else {
        try e.expectEqual(null, try inspect(test_io, tmp.dir, candidate));
    }

    var oversized = candidate;
    oversized.length = (arena.Options{}).max_blob_bytes + 1;
    try e.expectError(error.OverBudget, inspect(test_io, tmp.dir, oversized));
}
