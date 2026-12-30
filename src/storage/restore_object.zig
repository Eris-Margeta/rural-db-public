//! Pull one independently named loose RURALTX1 object into private restore
//! staging. The owner holds the exclusive destination lock and discards the
//! staging arena on failure. Only the canonical object may be installed.
const std = @import("std");
const arena = @import("arena.zig");
const loose = @import("transaction_loose.zig");
const publication = @import("publish_directory.zig");
const slots = @import("transaction_slots.zig");
const Io = std.Io;

const max_bytes = (arena.Options{}).max_blob_bytes;
const chunk_bytes = 64 * 1024;
const stage_prefix = ".restore-object-";
const stage_name_size = stage_prefix.len + 32;

/// Objects count attempted pulls. Bytes reserve the entire source content
/// before any content read, without refund on failure. The destination
/// verification is a second, bounded pass over the same number of bytes.
pub const Budget = struct { objects: u64, bytes: u64 };

/// Install an independent new file at the expected address. Any existing
/// destination is a conflict, even if its contents are identical. A failure
/// after installation may leave the canonical file in the private arena.
pub fn copy(io: Io, source: Io.Dir, dest: Io.Dir, hash: arena.Hash, budget: *Budget) !void {
    return copyWithSourceError(io, source, dest, hash, budget, error.Corrupt, null);
}

/// A donor search may skip a source that is proven invalid. Destination
/// failures and source I/O failures still end the attempt with their own
/// errors. Count rejected donor attempts against the original budget.
pub fn copyFromDonor(io: Io, source: Io.Dir, dest: Io.Dir, hash: arena.Hash, budget: *Budget) !void {
    return copyWithSourceError(io, source, dest, hash, budget, error.UnverifiedDonor, null);
}

/// Check the requested object limit and remaining replay credit on donor
/// metadata before staging or charging for content.
pub fn copyFromDonorBounded(io: Io, source: Io.Dir, dest: Io.Dir, hash: arena.Hash, budget: *Budget, read_limit: u64, replay_bytes: u64) !void {
    return copyWithSourceError(io, source, dest, hash, budget, error.UnverifiedDonor, .{
        .read_limit = read_limit,
        .replay_bytes = replay_bytes,
    });
}

/// Remote donor metadata and bounded positional reads. Each read must fill
/// the requested buffer for the specified address and declared object size.
pub const Stream = struct {
    context: *anyopaque,
    size: *const fn (*anyopaque, arena.Hash) anyerror!u64,
    read: *const fn (*anyopaque, arena.Hash, u64, u64, []u8) anyerror!usize,
};

pub fn copyFromStream(io: Io, dest: Io.Dir, hash: arena.Hash, budget: *Budget, stream: Stream, permission: loose.Pull) !void {
    try beginAttempt(hash, budget);
    try permission.fetch(permission.context, hash);
    const declared_size = stream.size(stream.context, hash);
    try permission.fetch(permission.context, hash);
    const size = try declared_size;
    if (size > max_bytes) return error.UnverifiedDonor;
    if (size > budget.bytes) return error.OverBudget;

    const name = arena.hexName(hash);
    const shard = try openUnoccupiedShard(io, dest, &name);
    defer shard.close(io);
    var stage = try createStage(io, shard);
    defer stage.close(io, shard);
    budget.bytes -= size;
    try verifyStream(io, stream, permission, stage.file, hash, size);
    try installStage(io, dest, shard, &stage, &name, hash, size, permission);
}

const SourceError = error{ Corrupt, UnverifiedDonor };
const ReadLimits = struct { read_limit: u64, replay_bytes: u64 };

fn beginAttempt(hash: arena.Hash, budget: *Budget) !void {
    if (budget.objects == 0) return error.OverBudget;
    budget.objects -= 1;
    if (hash[0] != 0x1e or hash[1] != 0x20) return error.Corrupt;
}

fn copyWithSourceError(io: Io, source: Io.Dir, dest: Io.Dir, hash: arena.Hash, budget: *Budget, invalid_source: SourceError, limits: ?ReadLimits) !void {
    try beginAttempt(hash, budget);
    // Let the metadata-only opener classify path integrity separately from
    // the profile size cap. Both limits are still enforced before reading.
    const input = loose.open(io, source, hash, std.math.maxInt(u64), .{}) catch |err| switch (err) {
        error.Corrupt => return invalid_source,
        else => return err,
    };
    defer input.close(io);
    const original = try input.stat(io);
    if (!regular(original)) return invalid_source;
    if (limits) |bound| {
        if (original.size > bound.read_limit) return error.UnverifiedDonor;
        if (original.size > bound.replay_bytes) return error.OverBudget;
    }
    if (original.size > max_bytes) return error.Corrupt;
    if (original.size > budget.bytes) return error.OverBudget;

    const name = arena.hexName(hash);
    const shard = try openUnoccupiedShard(io, dest, &name);
    defer shard.close(io);
    var stage = try createStage(io, shard);
    defer stage.close(io, shard);
    budget.bytes -= original.size;
    try verify(io, input, original, hash, stage.file, invalid_source);
    try installStage(io, dest, shard, &stage, &name, hash, original.size, null);
}

fn installStage(io: Io, dest: Io.Dir, shard: Io.Dir, stage: *Stage, name: []const u8, hash: arena.Hash, size: u64, permission: ?loose.Pull) !void {
    const staged = try stage.file.stat(io);
    if (!regular(staged) or staged.size != size) return error.Corrupt;
    try verify(io, stage.file, staged, hash, null, error.Corrupt);
    try slots.barrier(io, stage.file);
    const named = try shard.statFile(io, &stage.name, .{ .follow_symlinks = false });
    if (!same(staged, named)) return error.Corrupt;
    if (permission) |pull| try pull.fetch(pull.context, hash);
    try publication.install(io, shard, &stage.name, shard, name);
    stage.installed = true;
    try barrierDir(io, shard);
    try barrierDir(io, dest);

    const published = try loose.open(io, dest, hash, size, .{});
    defer published.close(io);
    const actual = try published.stat(io);
    // The exclusive rename can change ctime. The verified inode and mtime
    // must still match, with a single link, at the canonical name.
    if (!regular(actual) or staged.inode != actual.inode or staged.size != actual.size or
        !std.meta.eql(staged.mtime, actual.mtime)) return error.Corrupt;
}

fn regular(stat: Io.File.Stat) bool {
    return stat.kind == .file and stat.nlink == 1;
}

fn same(before: Io.File.Stat, after: Io.File.Stat) bool {
    return regular(after) and before.inode == after.inode and before.size == after.size and
        std.meta.eql(before.mtime, after.mtime) and std.meta.eql(before.ctime, after.ctime);
}

pub fn verifySource(io: Io, opened: loose.Opened, hash: arena.Hash) !void {
    if (hash[0] != 0x1e or hash[1] != 0x20 or opened.stat.size > max_bytes) return error.Corrupt;
    try verify(io, opened.file, opened.stat, hash, null, error.Corrupt);
}

fn verify(io: Io, file: Io.File, initial: Io.File.Stat, hash: arena.Hash, output: ?Io.File, invalid_contents: SourceError) !void {
    var buffer: [chunk_bytes]u8 = undefined;
    var hasher = std.crypto.hash.Blake3.init(.{});
    var offset: u64 = 0;
    while (offset < initial.size) {
        const chunk = buffer[0..@intCast(@min(buffer.len, initial.size - offset))];
        if (try file.readPositionalAll(io, chunk, offset) != chunk.len) return invalid_contents;
        hasher.update(chunk);
        if (output) |dest| try dest.writePositionalAll(io, chunk, offset);
        offset += chunk.len;
    }
    if (try file.readPositionalAll(io, buffer[0..1], offset) != 0 or
        !same(initial, try file.stat(io))) return invalid_contents;
    if (!matches(&hasher, hash)) return invalid_contents;
}

fn verifyStream(io: Io, stream: Stream, permission: loose.Pull, output: Io.File, hash: arena.Hash, size: u64) !void {
    var buffer: [chunk_bytes]u8 = undefined;
    var hasher = std.crypto.hash.Blake3.init(.{});
    var offset: u64 = 0;
    while (offset < size) {
        const chunk = buffer[0..@intCast(@min(buffer.len, size - offset))];
        try permission.fetch(permission.context, hash);
        const count = stream.read(stream.context, hash, size, offset, chunk);
        try permission.fetch(permission.context, hash);
        if (try count != chunk.len) return error.UnverifiedDonor;
        hasher.update(chunk);
        try output.writePositionalAll(io, chunk, offset);
        offset += chunk.len;
    }
    if (!matches(&hasher, hash)) return error.UnverifiedDonor;
}

fn matches(hasher: *const std.crypto.hash.Blake3, hash: arena.Hash) bool {
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    return std.mem.eql(u8, &digest, hash[2..]);
}

fn openUnoccupiedShard(io: Io, dest: Io.Dir, name: []const u8) !Io.Dir {
    const shard = try openShard(io, dest, name[4..6]);
    errdefer shard.close(io);
    if (shard.statFile(io, name, .{ .follow_symlinks = false })) |_| {
        return error.PathAlreadyExists;
    } else |err| switch (err) {
        error.FileNotFound => return shard,
        else => return err,
    }
}

fn openShard(io: Io, dir: Io.Dir, name: []const u8) !Io.Dir {
    return dir.openDir(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => blk: {
            try dir.createDir(io, name, .fromMode(0o700));
            break :blk try dir.openDir(io, name, .{ .follow_symlinks = false });
        },
        error.NotDir, error.SymLinkLoop => error.Corrupt,
        else => err,
    };
}

fn barrierDir(io: Io, dir: Io.Dir) !void {
    const file = try dir.openFile(io, ".", .{ .allow_directory = true, .follow_symlinks = false });
    defer file.close(io);
    try slots.barrier(io, file);
}

/// A previous attempt can die between a verified no-replace rename
/// and its directory sync. On retry the name already exists, so cover
/// every shard visited by the replay, including those with no new pull.
pub fn coverShards(io: Io, dir: Io.Dir, used: *const [256]bool) !void {
    for (used, 0..) |present, index| {
        if (!present) continue;
        const name = std.fmt.bytesToHex([_]u8{@intCast(index)}, .lower);
        const shard = try dir.openDir(io, &name, .{ .follow_symlinks = false });
        defer shard.close(io);
        try barrierDir(io, shard);
    }
    try barrierDir(io, dir);
}

const Stage = struct {
    name: [stage_name_size]u8,
    file: Io.File,
    installed: bool = false,

    fn close(self: Stage, io: Io, shard: Io.Dir) void {
        defer self.file.close(io);
        if (!self.installed) {
            const protection = io.swapCancelProtection(.blocked);
            defer _ = io.swapCancelProtection(protection);
            shard.deleteFile(io, &self.name) catch {};
        }
    }
};

fn createStage(io: Io, dir: Io.Dir) !Stage {
    for (0..8) |_| {
        var nonce: [16]u8 = undefined;
        try io.randomSecure(&nonce);
        const name = stage_prefix.* ++ std.fmt.bytesToHex(nonce, .lower);
        const file = dir.createFile(io, &name, .{ .exclusive = true, .truncate = false, .read = true, .permissions = .fromMode(0o600) }) catch |err| switch (err) {
            error.PathAlreadyExists => continue,
            else => return err,
        };
        return .{ .name = name, .file = file };
    }
    return error.TemporaryNameUnavailable;
}

const e = std.testing;
const test_io = e.io;
const a = e.allocator;

fn testShard(dir: Io.Dir, hash: arena.Hash) !Io.Dir {
    const name = arena.hexName(hash);
    try dir.createDir(test_io, name[4..6], .fromMode(0o700));
    return dir.openDir(test_io, name[4..6], .{ .iterate = true });
}

test "custody restore object streams an independent multi-buffer copy and refuses an existing name" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const source = try tmp.dir.createDirPathOpen(test_io, "source", .{});
    defer source.close(test_io);
    const dest = try tmp.dir.createDirPathOpen(test_io, "dest", .{});
    defer dest.close(test_io);
    const bytes = try a.alloc(u8, 2 * 64 * 1024 + 97);
    defer a.free(bytes);
    var random = std.Random.DefaultPrng.init(1234);
    random.random().bytes(bytes);
    const hash = arena.blake3Multihash(bytes);
    const name = arena.hexName(hash);
    const shard = try testShard(source, hash);
    defer shard.close(test_io);
    try shard.writeFile(test_io, .{ .sub_path = &name, .data = bytes });
    try shard.writeFile(test_io, .{ .sub_path = ".repair-q-orphan", .data = "quarantine evidence" });

    var budget: Budget = .{ .objects = 2, .bytes = bytes.len };
    try copy(test_io, source, dest, hash, &budget);
    try e.expectEqualDeep(Budget{ .objects = 1, .bytes = 0 }, budget);
    budget.bytes = bytes.len;
    try e.expectError(error.PathAlreadyExists, copy(test_io, source, dest, hash, &budget));
    try e.expectEqualDeep(Budget{ .objects = 0, .bytes = bytes.len }, budget);
    const result = try dest.openDir(test_io, name[4..6], .{ .iterate = true });
    defer result.close(test_io);
    var entries = result.iterate();
    const entry = (try entries.next(test_io)) orelse return error.TestMissingObject;
    try e.expectEqualStrings(&name, entry.name);
    try e.expect((try entries.next(test_io)) == null);
    const copied = try result.readFileAlloc(test_io, &name, a, .limited(bytes.len + 1));
    defer a.free(copied);
    try e.expectEqualSlices(u8, bytes, copied);
    const old = try shard.statFile(test_io, &name, .{});
    const new = try result.statFile(test_io, &name, .{});
    try e.expect(old.inode != new.inode and old.nlink == 1 and new.nlink == 1);
}

test "custody restore object charges attempted IO and publishes only the expected hash" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const source = try tmp.dir.createDirPathOpen(test_io, "source", .{});
    defer source.close(test_io);
    const dest = try tmp.dir.createDirPathOpen(test_io, "dest", .{ .open_options = .{ .iterate = true } });
    defer dest.close(test_io);
    const hash = arena.blake3Multihash("good");
    const name = arena.hexName(hash);
    var budget: Budget = .{ .objects = 0, .bytes = 16 };
    try e.expectError(error.OverBudget, copy(test_io, source, dest, hash, &budget));
    budget.objects = 4;
    try e.expectError(error.NotFound, copy(test_io, source, dest, hash, &budget));
    try e.expectEqualDeep(Budget{ .objects = 3, .bytes = 16 }, budget);
    const shard = try testShard(source, hash);
    defer shard.close(test_io);
    try shard.writeFile(test_io, .{ .sub_path = &name, .data = "evil" });
    budget.bytes = 3;
    try e.expectError(error.OverBudget, copy(test_io, source, dest, hash, &budget));
    try e.expectEqualDeep(Budget{ .objects = 2, .bytes = 3 }, budget);
    var dirs = dest.iterate();
    try e.expect((try dirs.next(test_io)) == null);
    budget.bytes = 4;
    try e.expectError(error.Corrupt, copy(test_io, source, dest, hash, &budget));
    try e.expectEqualDeep(Budget{ .objects = 1, .bytes = 0 }, budget);
    const empty = try dest.openDir(test_io, name[4..6], .{ .iterate = true });
    defer empty.close(test_io);
    var entries = empty.iterate();
    try e.expect((try entries.next(test_io)) == null);
    // A sparse file beyond the profile limit is refused before content IO.
    const large = try shard.openFile(test_io, &name, .{ .mode = .read_write });
    defer large.close(test_io);
    try large.setLength(test_io, max_bytes + 1);
    budget.bytes = max_bytes + 1;
    try e.expectError(error.Corrupt, copy(test_io, source, dest, hash, &budget));
    try e.expectEqualDeep(Budget{ .objects = 0, .bytes = max_bytes + 1 }, budget);
}

test "custody restore object refuses source and destination aliases" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const source = try tmp.dir.createDirPathOpen(test_io, "source", .{});
    defer source.close(test_io);
    const dest = try tmp.dir.createDirPathOpen(test_io, "dest", .{});
    defer dest.close(test_io);
    const bytes = "";
    const hash = arena.blake3Multihash(bytes);
    const name = arena.hexName(hash);
    const shard = try testShard(source, hash);
    defer shard.close(test_io);
    try shard.writeFile(test_io, .{ .sub_path = "alias", .data = bytes });
    try shard.symLink(test_io, "alias", &name, .{});
    var budget: Budget = .{ .objects = 6, .bytes = 0 };
    try e.expectError(error.Corrupt, copy(test_io, source, dest, hash, &budget));
    try shard.deleteFile(test_io, &name);
    try shard.hardLink("alias", shard, &name, test_io, .{});
    try e.expectError(error.Corrupt, copy(test_io, source, dest, hash, &budget));
    try shard.deleteFile(test_io, "alias");
    try e.expectError(error.PathAlreadyExists, copy(test_io, source, source, hash, &budget));

    try dest.createDir(test_io, "elsewhere", .fromMode(0o700));
    try dest.symLink(test_io, "elsewhere", name[4..6], .{ .is_directory = true });
    try e.expectError(error.Corrupt, copy(test_io, source, dest, hash, &budget));
    try dest.deleteFile(test_io, name[4..6]);
    const dst_shard = try testShard(dest, hash);
    defer dst_shard.close(test_io);
    try dst_shard.symLink(test_io, "missing", &name, .{});
    try e.expectError(error.PathAlreadyExists, copy(test_io, source, dest, hash, &budget));
    try dst_shard.deleteFile(test_io, &name);
    try copy(test_io, source, dest, hash, &budget);
    try e.expectEqualDeep(Budget{ .objects = 0, .bytes = 0 }, budget);
}

test "custody restore object donor fallback distinguishes invalid source from destination and budget errors" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const source = try tmp.dir.createDirPathOpen(test_io, "source", .{});
    defer source.close(test_io);
    const dest = try tmp.dir.createDirPathOpen(test_io, "dest", .{});
    defer dest.close(test_io);
    const bytes = "good";
    const hash = arena.blake3Multihash(bytes);
    const name = arena.hexName(hash);
    var budget: Budget = .{ .objects = 10, .bytes = bytes.len * 2 };
    try e.expectError(error.NotFound, copyFromDonor(test_io, source, dest, hash, &budget));

    const shard = try testShard(source, hash);
    defer shard.close(test_io);
    try shard.symLink(test_io, "missing", &name, .{});
    try e.expectError(error.UnverifiedDonor, copyFromDonor(test_io, source, dest, hash, &budget));
    try shard.deleteFile(test_io, &name);
    try shard.writeFile(test_io, .{ .sub_path = &name, .data = "evil" });
    try e.expectError(error.UnverifiedDonor, copyFromDonor(test_io, source, dest, hash, &budget));
    try e.expectEqualDeep(Budget{ .objects = 7, .bytes = bytes.len }, budget);
    const empty = try dest.openDir(test_io, name[4..6], .{ .iterate = true });
    defer empty.close(test_io);
    var entries = empty.iterate();
    try e.expect((try entries.next(test_io)) == null);
    try dest.deleteDir(test_io, name[4..6]);

    try shard.writeFile(test_io, .{ .sub_path = &name, .data = bytes });
    try dest.symLink(test_io, "missing", name[4..6], .{ .is_directory = true });
    try e.expectError(error.Corrupt, copyFromDonor(test_io, source, dest, hash, &budget));
    try dest.deleteFile(test_io, name[4..6]);
    budget.bytes = bytes.len - 1;
    try e.expectError(error.OverBudget, copyFromDonor(test_io, source, dest, hash, &budget));
    budget.bytes = bytes.len;
    try copyFromDonor(test_io, source, dest, hash, &budget);
    budget.bytes = bytes.len;
    try e.expectError(error.PathAlreadyExists, copyFromDonor(test_io, source, dest, hash, &budget));
    try e.expectEqualDeep(Budget{ .objects = 3, .bytes = bytes.len }, budget);
}

const TestStream = struct {
    hash: arena.Hash,
    bytes: []const u8,
    declared_size: ?u64 = null,
    count: ?usize = null,
    metadata_calls: usize = 0,
    permission_calls: usize = 0,
    read_calls: usize = 0,
    next_offset: u64 = 0,
    revoke_on_read: bool = false,
    deny_after: ?usize = null,

    fn stream(self: *TestStream) Stream {
        return .{ .context = self, .size = getSize, .read = read };
    }

    fn permission(self: *TestStream) loose.Pull {
        return .{ .context = self, .fetch = checkPermission };
    }

    fn getSize(context: *anyopaque, hash: arena.Hash) !u64 {
        const self: *TestStream = @ptrCast(@alignCast(context));
        try e.expectEqual(self.hash, hash);
        self.metadata_calls += 1;
        return self.declared_size orelse self.bytes.len;
    }

    fn checkPermission(context: *anyopaque, hash: arena.Hash) !void {
        const self: *TestStream = @ptrCast(@alignCast(context));
        try e.expectEqual(self.hash, hash);
        self.permission_calls += 1;
        if (self.deny_after) |allowed| {
            if (self.permission_calls > allowed) return error.AccessDenied;
        }
    }

    fn read(context: *anyopaque, hash: arena.Hash, size: u64, offset: u64, buffer: []u8) !usize {
        const self: *TestStream = @ptrCast(@alignCast(context));
        try e.expectEqual(self.hash, hash);
        try e.expectEqual(self.bytes.len, size);
        try e.expectEqual(self.next_offset, offset);
        try e.expectEqual(@min(chunk_bytes, size - offset), buffer.len);
        try e.expect(buffer.len > 0);
        @memcpy(buffer, self.bytes[@intCast(offset)..][0..buffer.len]);
        self.next_offset += buffer.len;
        self.read_calls += 1;
        if (self.revoke_on_read) self.deny_after = self.permission_calls;
        return self.count orelse buffer.len;
    }
};

fn expectShardContents(dest: Io.Dir, hash: arena.Hash, expected: ?[]const u8) !void {
    const name = arena.hexName(hash);
    const shard = try dest.openDir(test_io, name[4..6], .{ .iterate = true });
    defer shard.close(test_io);
    var entries = shard.iterate();
    if (expected) |bytes| {
        const entry = (try entries.next(test_io)) orelse return error.TestMissingObject;
        try e.expectEqualStrings(&name, entry.name);
        const actual = try shard.readFileAlloc(test_io, &name, a, .limited(bytes.len + 1));
        defer a.free(actual);
        try e.expectEqualSlices(u8, bytes, actual);
    }
    try e.expect((try entries.next(test_io)) == null);
}

test "custody restore object stream installs multichunk and empty objects" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = try a.alloc(u8, 2 * chunk_bytes + 17);
    defer a.free(bytes);
    var random = std.Random.DefaultPrng.init(6829);
    random.random().bytes(bytes);
    var budget: Budget = .{ .objects = 2, .bytes = bytes.len };

    for ([_][]const u8{ bytes, "" }, [_]usize{ 3, 0 }) |content, reads| {
        var donor: TestStream = .{ .hash = arena.blake3Multihash(content), .bytes = content };
        try copyFromStream(test_io, tmp.dir, donor.hash, &budget, donor.stream(), donor.permission());
        try e.expectEqual(@as(usize, 1), donor.metadata_calls);
        try e.expectEqual(reads, donor.read_calls);
        try e.expectEqual(3 + 2 * reads, donor.permission_calls);
        try expectShardContents(tmp.dir, donor.hash, content);
    }
    try e.expectEqualDeep(Budget{ .objects = 0, .bytes = 0 }, budget);
}

test "custody restore object stream rechecks permission and discards a revoked transfer" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = "content";
    const hash = arena.blake3Multihash(bytes);
    var donor: TestStream = .{ .hash = hash, .bytes = bytes, .revoke_on_read = true };
    var budget: Budget = .{ .objects = 4, .bytes = 2 * bytes.len };
    try e.expectError(error.AccessDenied, copyFromStream(test_io, tmp.dir, hash, &budget, donor.stream(), donor.permission()));
    try e.expectEqual(@as(usize, 1), donor.read_calls);
    try e.expectEqual(@as(usize, 4), donor.permission_calls);
    try expectShardContents(tmp.dir, hash, null);
    try e.expectEqualDeep(Budget{ .objects = 3, .bytes = bytes.len }, budget);

    for ([_]usize{ 0, 1, 4 }, [_]usize{ 0, 1, 1 }, [_]usize{ 0, 0, 1 }) |allowed, metadata, reads| {
        donor = .{ .hash = hash, .bytes = bytes, .deny_after = allowed };
        try e.expectError(error.AccessDenied, copyFromStream(test_io, tmp.dir, hash, &budget, donor.stream(), donor.permission()));
        try e.expectEqual(metadata, donor.metadata_calls);
        try e.expectEqual(reads, donor.read_calls);
        try expectShardContents(tmp.dir, hash, null);
    }
    try e.expectEqualDeep(Budget{ .objects = 0, .bytes = 0 }, budget);
}

test "custody restore object stream rejects mismatched content and malformed chunk lengths" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const hash = arena.blake3Multihash("good");
    const bytes = "evil";
    var budget: Budget = .{ .objects = 3, .bytes = 3 * bytes.len };
    for ([_]?usize{ null, bytes.len - 1, bytes.len + 1 }) |count| {
        var donor: TestStream = .{ .hash = hash, .bytes = bytes, .count = count };
        try e.expectError(error.UnverifiedDonor, copyFromStream(test_io, tmp.dir, hash, &budget, donor.stream(), donor.permission()));
        try e.expectEqual(@as(usize, 1), donor.read_calls);
        try expectShardContents(tmp.dir, hash, null);
    }
    try e.expectEqualDeep(Budget{ .objects = 0, .bytes = 0 }, budget);
}

test "custody restore object stream observes limits and refuses to replace an existing object" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const bytes = "content";
    const hash = arena.blake3Multihash(bytes);
    var donor: TestStream = .{ .hash = hash, .bytes = bytes };
    var budget: Budget = .{ .objects = 0, .bytes = bytes.len };
    try e.expectError(error.OverBudget, copyFromStream(test_io, tmp.dir, hash, &budget, donor.stream(), donor.permission()));
    try e.expectEqual(@as(usize, 0), donor.permission_calls);

    budget.objects = 4;
    budget.bytes = bytes.len - 1;
    try e.expectError(error.OverBudget, copyFromStream(test_io, tmp.dir, hash, &budget, donor.stream(), donor.permission()));
    try e.expectEqualDeep(Budget{ .objects = 3, .bytes = bytes.len - 1 }, budget);
    donor.declared_size = max_bytes + 1;
    try e.expectError(error.UnverifiedDonor, copyFromStream(test_io, tmp.dir, hash, &budget, donor.stream(), donor.permission()));
    try e.expectEqualDeep(Budget{ .objects = 2, .bytes = bytes.len - 1 }, budget);
    try e.expectEqual(@as(usize, 0), donor.read_calls);

    donor.declared_size = null;
    budget.bytes = bytes.len;
    const shard = try testShard(tmp.dir, hash);
    defer shard.close(test_io);
    const name = arena.hexName(hash);
    try shard.writeFile(test_io, .{ .sub_path = &name, .data = "existing" });
    try e.expectError(error.PathAlreadyExists, copyFromStream(test_io, tmp.dir, hash, &budget, donor.stream(), donor.permission()));
    try e.expectEqualDeep(Budget{ .objects = 1, .bytes = bytes.len }, budget);
    try e.expectEqual(@as(usize, 0), donor.read_calls);
    try expectShardContents(tmp.dir, hash, "existing");
}

// Case, size, initial objects and bytes, object and byte debits, reads, result, published.
const remote_custody_vectors =
    // BEGIN REMOTE CUSTODY VECTORS
    \\denied 17 2 0 1 0 0 AccessDenied 0
    \\objects 17 0 17 0 0 0 OverBudget 0
    \\bytes 17 2 16 1 0 0 OverBudget 0
    \\empty 0 1 0 1 0 0 ok 1
    \\single 17 1 17 1 17 1 ok 1
    \\boundary 65536 1 65536 1 65536 1 ok 1
    \\multi 131073 2 131090 1 131073 3 ok 1
    \\short 131073 2 131090 1 131073 1 UnverifiedDonor 0
    \\corrupt 65537 1 65537 1 65537 2 UnverifiedDonor 0
    \\revoked 131073 2 131090 1 131073 1 AccessDenied 0
    \\final 17 1 17 1 17 1 AccessDenied 0
    // END REMOTE CUSTODY VECTORS
;

test "custody restore object stream matches Bend2 debit and publication vectors" {
    var rows = std.mem.tokenizeScalar(u8, remote_custody_vectors, '\n');
    while (rows.next()) |row| {
        var fields = std.mem.tokenizeScalar(u8, row, ' ');
        const label = fields.next().?;
        const size = try std.fmt.parseInt(usize, fields.next().?, 10);
        const objects = try std.fmt.parseInt(u64, fields.next().?, 10);
        const bytes = try std.fmt.parseInt(u64, fields.next().?, 10);
        const object_debit = try std.fmt.parseInt(u64, fields.next().?, 10);
        const byte_debit = try std.fmt.parseInt(u64, fields.next().?, 10);
        const reads = try std.fmt.parseInt(usize, fields.next().?, 10);
        const outcome = fields.next().?;
        const published = try std.fmt.parseInt(u1, fields.next().?, 10) == 1;
        try e.expect(fields.next() == null);

        var tmp = e.tmpDir(.{ .iterate = true });
        defer tmp.cleanup();
        const data = try a.alloc(u8, size);
        defer a.free(data);
        @memset(data, 'R');
        const hash = arena.blake3Multihash(data);
        var donor: TestStream = .{ .hash = hash, .bytes = data };
        if (std.mem.eql(u8, label, "denied")) donor.deny_after = 0;
        if (std.mem.eql(u8, label, "short")) donor.count = 0;
        if (std.mem.eql(u8, label, "corrupt")) data[data.len - 1] = 'Z';
        if (std.mem.eql(u8, label, "revoked")) donor.revoke_on_read = true;
        if (std.mem.eql(u8, label, "final")) donor.deny_after = 4;

        var budget: Budget = .{ .objects = objects, .bytes = bytes };
        const result = copyFromStream(test_io, tmp.dir, hash, &budget, donor.stream(), donor.permission());
        try e.expectEqualStrings(outcome, if (result) |_| "ok" else |err| @errorName(err));
        try e.expectEqualDeep(Budget{ .objects = objects - object_debit, .bytes = bytes - byte_debit }, budget);
        try e.expectEqual(reads, donor.read_calls);
        var shards = tmp.dir.iterate();
        if (published or (try shards.next(test_io)) != null)
            try expectShardContents(tmp.dir, hash, if (published) data else null);
    }
}

test "custody restore object bounded local donor checks both limits before staging" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const source = try tmp.dir.createDirPathOpen(test_io, "source", .{});
    defer source.close(test_io);
    const dest = try tmp.dir.createDirPathOpen(test_io, "dest", .{ .open_options = .{ .iterate = true } });
    defer dest.close(test_io);
    const bytes = "verified donor bytes";
    const hash = arena.blake3Multihash(bytes);
    const name = arena.hexName(hash);
    const shard = try testShard(source, hash);
    defer shard.close(test_io);
    try shard.writeFile(test_io, .{ .sub_path = &name, .data = bytes });

    var budget: Budget = .{ .objects = 3, .bytes = bytes.len };
    try e.expectError(error.UnverifiedDonor, copyFromDonorBounded(test_io, source, dest, hash, &budget, bytes.len - 1, bytes.len));
    try e.expectEqualDeep(Budget{ .objects = 2, .bytes = bytes.len }, budget);
    var before_replay_limit = dest.iterate();
    try e.expect((try before_replay_limit.next(test_io)) == null);

    try e.expectError(error.OverBudget, copyFromDonorBounded(test_io, source, dest, hash, &budget, bytes.len, bytes.len - 1));
    try e.expectEqualDeep(Budget{ .objects = 1, .bytes = bytes.len }, budget);
    var before_exact_limit = dest.iterate();
    try e.expect((try before_exact_limit.next(test_io)) == null);

    try copyFromDonorBounded(test_io, source, dest, hash, &budget, bytes.len, bytes.len);
    try e.expectEqualDeep(Budget{ .objects = 0, .bytes = 0 }, budget);
    try expectShardContents(dest, hash, bytes);
}
