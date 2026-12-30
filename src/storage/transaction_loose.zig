//! File discipline for the private RURALTX1 directory. Only the offline
//! restorer may replace a damaged file. No pack or chunk lookup is allowed.
const std = @import("std");
const Io = std.Io;
const faultio = @import("grove_fault_io.zig");
const arena = @import("arena.zig");
const Snapshot = @import("transaction_retention.zig").Snapshot;
const Hash = arena.Hash;

/// Installed only during an exclusive offline walk. Count attempted visits
/// before opening, then reserve entire contents before reading or hashing.
pub const Meter = struct {
    visits: u64,
    bytes: u64,
    stop_at: ?Hash = null,
    reached: bool = false,
    exhausted: bool = false,
    observe: ?struct {
        context: *anyopaque,
        visit: *const fn (*anyopaque, Hash, u64) anyerror!void,
    } = null,

    pub fn begin(self: *Meter, hash: Hash) !void {
        if (self.visits == 0) return self.refuse();
        self.visits -= 1;
        if (self.stop_at) |address| if (std.meta.eql(address, hash)) {
            self.reached = true;
            return error.TargetReached;
        };
    }

    pub fn reserve(self: *Meter, size: u64) !void {
        if (size > self.bytes) return self.refuse();
        self.bytes -= size;
    }

    fn account(self: *Meter, hash: Hash, size: u64) !void {
        try self.reserve(size);
        if (self.observe) |observer| try observer.visit(observer.context, hash, size);
    }

    fn refuse(self: *Meter) error{OverBudget} {
        self.exhausted = true;
        return error.OverBudget;
    }
};

/// A private replacement build may fetch a missing address into its own
/// staging directory. Normal, repair and final audit reads never fetch.
pub const Pull = struct {
    context: *anyopaque,
    fetch: *const fn (*anyopaque, Hash) anyerror!void,
};
/// A miss may acquire bytes, so it needs the reader's limit before
/// contacting a donor. An authorization callback never acquires bytes.
pub const OnMiss = struct {
    context: *anyopaque,
    fetch: *const fn (*anyopaque, Hash, u64) anyerror!void,
};

/// A bounded cache of confirmed full loose reads for one exclusive keeper
/// open. Cache storage is optional and its bytes never escape to the caller.
/// Cooperating owners keep files immutable while the directory is locked.
/// A matching stamp cannot surface a new device error or bit rot between reads.
pub const ReplayCache = struct {
    const entry_count = 128;
    const object_limit = 1024;
    const Entry = struct {
        valid: bool,
        hash: Hash,
        stat: Io.File.Stat,
        bytes: [object_limit]u8,
    };
    const Entries = [entry_count]Entry;

    a: std.mem.Allocator,
    entries: ?*Entries = null,
    unavailable: bool = false,

    pub fn init(a: std.mem.Allocator) ReplayCache {
        return .{ .a = a };
    }

    pub fn deinit(self: *ReplayCache) void {
        if (self.entries) |entries| {
            std.crypto.secureZero(u8, std.mem.asBytes(entries));
            self.a.destroy(entries);
        }
        self.* = undefined;
    }

    fn slot(hash: Hash) usize {
        return hash[2] % entry_count;
    }

    /// Call only after a normal open has charged and validated the file.
    /// The caller still confirms the opened file and authenticates the copy.
    pub fn copy(self: *const ReplayCache, hash: Hash, stat: Io.File.Stat, out: []u8) bool {
        const entries = self.entries orelse return false;
        const entry = &entries[slot(hash)];
        if (out.len > object_limit or out.len != stat.size or !entry.valid or
            !std.meta.eql(entry.hash, hash) or !sameStamp(entry.stat, stat)) return false;
        @memcpy(out, entry.bytes[0..out.len]);
        return true;
    }

    /// Admit bytes only after both file confirmation and full authentication.
    pub fn remember(self: *ReplayCache, hash: Hash, stat: Io.File.Stat, bytes: []const u8) void {
        if (self.unavailable or bytes.len > object_limit or bytes.len != stat.size) return;
        const entries = self.entries orelse blk: {
            const storage = self.a.create(Entries) catch {
                self.unavailable = true;
                return;
            };
            for (storage) |*entry| entry.valid = false;
            self.entries = storage;
            break :blk storage;
        };
        const entry = &entries[slot(hash)];
        entry.hash = hash;
        entry.stat = stat;
        @memcpy(entry.bytes[0..bytes.len], bytes);
        entry.valid = true;
    }
};

pub const Profile = struct {
    meter: ?*Meter = null,
    pull: ?OnMiss = null,
    authorize: ?Pull = null,
    /// Only a private reducer view uses this field. Never attach a batch
    /// to the live Arena, an offline audit, or a retained reader.
    batch: ?*@import("transaction_batch.zig").Batch = null,
    /// Immutable objects held by the owner for this view's entire lifetime.
    retained: ?*const Snapshot = null,
    /// Exclusive alternative to a resident snapshot.
    indexed: ?*@import("transaction_indexed_read.zig").Reader = null,
    /// Borrows scratch owned by a single certified or indexed keeper open.
    replay_cache: ?*ReplayCache = null,
    /// Offline keeper validation must prove its image without disk fallback.
    retained_only: bool = false,
    /// Guarded live handles expose read-only storage. Only the reducer's
    /// private views may stage or flush an admitted batch.
    guarded: bool = false,

    fn validate(self: Profile) !void {
        if (self.retained_only and self.retained == null and self.indexed == null) return error.InvalidProfile;
        if (self.replay_cache != null and (self.meter == null or (self.retained == null and self.indexed == null) or
            self.retained_only)) return error.InvalidProfile;
        if (self.indexed != null and (self.retained != null or self.batch != null or
            self.pull != null or self.authorize != null or self.guarded)) return error.InvalidProfile;
        if (self.batch != null and (self.meter != null or self.retained != null or self.pull != null or
            self.authorize != null or self.guarded)) return error.InvalidProfile;
        if (self.retained != null and (self.pull != null or self.authorize != null or self.guarded))
            return error.InvalidProfile;
    }

    pub fn indexedObject(self: Profile, hash: Hash, limit: u64) !?@import("transaction_checkpoint_index.zig").Location {
        const owner = self.indexed orelse return null;
        try self.validate();
        // A proven miss will be charged by loose.open. Refuse a depleted
        // budget before even traversing the bounded index for that miss.
        if (self.meter) |meter| if (meter.visits == 0) return meter.refuse();
        const loc = (try owner.locate(hash)) orelse {
            // A cold replay must prove the archived prefix in isolation.
            // A matching loose object cannot fill a hole in the archive.
            if (self.retained_only) return error.Corrupt;
            return null;
        };
        if (self.meter) |meter| try meter.begin(hash);
        if (loc.len > limit) return error.Corrupt;
        if (self.meter) |meter| try meter.account(hash, loc.len);
        return loc;
    }

    pub fn verifyIndexed(self: Profile, hash: Hash, limit: u64) !?u64 {
        const loc = try self.indexedObject(hash, limit) orelse return null;
        try self.indexed.?.read(hash, loc, 0, null);
        return loc.len;
    }

    pub fn staged(self: Profile, hash: Hash, limit: u64) !?[]const u8 {
        try self.validate();
        const candidate = if (self.retained) |snapshot|
            snapshot.lookup(hash)
        else if (self.batch) |batch|
            batch.lookup(hash)
        else
            return null;
        const bytes = candidate orelse {
            if (self.retained_only) return error.Corrupt;
            return null;
        };
        if (self.meter) |meter| try meter.begin(hash);
        if (bytes.len > limit) return error.Corrupt;
        if (self.meter) |meter| try meter.account(hash, bytes.len);
        if (!std.meta.eql(arena.blake3Multihash(bytes), hash)) return error.Corrupt;
        return bytes;
    }
};

fn shardFor(io: Io, dir: Io.Dir, name: []const u8) !Io.Dir {
    return dir.openDir(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => error.NotFound,
        error.NotDir, error.SymLinkLoop => error.Corrupt,
        else => err,
    };
}

/// The size charged to a transaction must be the same size the reader
/// allocates, authenticates and returns. Keep the validated descriptor stat
/// through that read. A concurrent change invalidates even a matching prefix.
pub const Opened = struct {
    file: Io.File,
    stat: Io.File.Stat,

    pub fn confirm(self: Opened, io: Io) !void {
        if (!sameStamp(self.stat, try self.file.stat(io))) return error.Corrupt;
    }
};

fn sameStamp(expected: Io.File.Stat, actual: Io.File.Stat) bool {
    return actual.kind == .file and actual.nlink == 1 and actual.inode == expected.inode and
        actual.size == expected.size and std.meta.eql(actual.mtime, expected.mtime) and
        std.meta.eql(actual.ctime, expected.ctime);
}

fn existing(io: Io, shard: Io.Dir, name: []const u8, limit: u64) !Opened {
    const expected = shard.statFile(io, name, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return error.NotFound,
        else => return err,
    };
    if (expected.kind != .file or expected.nlink != 1 or expected.size > limit) return error.Corrupt;
    const file = shard.openFile(io, name, .{ .follow_symlinks = false, .allow_directory = false }) catch |err| switch (err) {
        error.FileNotFound, error.SymLinkLoop, error.IsDir => return error.Corrupt,
        else => return err,
    };
    errdefer file.close(io);
    const opened = try file.stat(io);
    if (opened.kind != .file or opened.nlink != 1 or opened.inode != expected.inode or opened.size != expected.size) return error.Corrupt;
    return .{ .file = file, .stat = opened };
}

pub fn open(io: Io, dir: Io.Dir, hash: Hash, limit: u64, profile: ?Profile) !Io.File {
    return (try openObserved(io, dir, hash, limit, profile)).file;
}

pub fn openObserved(io: Io, dir: Io.Dir, hash: Hash, limit: u64, profile: ?Profile) !Opened {
    if (hash[0] != 0x1e or hash[1] != 0x20) return error.Corrupt;
    if (profile) |p| {
        try p.validate();
        if (p.retained_only) return error.Corrupt;
    }
    const meter = if (profile) |p| p.meter else null;
    if (meter) |m| try m.begin(hash);
    if (profile) |p| if (p.authorize) |gate| try gate.fetch(gate.context, hash);
    const opened = local(io, dir, hash, limit) catch |err| blk: {
        if (err != error.NotFound) return err;
        const pull = (profile orelse return err).pull orelse return err;
        try pull.fetch(pull.context, hash, limit);
        break :blk try local(io, dir, hash, limit);
    };
    errdefer opened.file.close(io);
    if (meter) |m| try m.account(hash, opened.stat.size);
    return opened;
}

fn local(io: Io, dir: Io.Dir, hash: Hash, limit: u64) !Opened {
    const hex = arena.hexName(hash);
    const shard = try shardFor(io, dir, hex[4..6]);
    defer shard.close(io);
    return existing(io, shard, &hex, limit);
}

fn compare(io: Io, file: Io.File, bytes: []const u8) !void {
    var buffer: [64 * 1024]u8 = undefined;
    var offset: usize = 0;
    while (offset < bytes.len) {
        const n = @min(buffer.len, bytes.len - offset);
        if (try faultio.readAll(.arena, io, file, buffer[0..n], offset) != n or
            !std.mem.eql(u8, buffer[0..n], bytes[offset..][0..n])) return error.Corrupt;
        offset += n;
    }
    if (try file.readPositionalAll(io, buffer[0..1], offset) != 0) return error.Corrupt;
}

/// Caller owns the only writer. A failed stage can leave a private orphan.
/// On retry confirm the data and both directories before using it again.
pub fn put(store: *arena.Arena, bytes: []const u8) !Hash {
    if (store.options.transaction == null or store.options.redaction or store.options.pack) return error.InvalidProfile;
    const profile = store.options.transaction.?;
    try profile.validate();
    if (profile.retained_only) return error.Corrupt;
    if (bytes.len > store.options.max_blob_bytes) return error.BlobTooLarge;
    if (profile.guarded) return error.SpaceAdmissionRequired;
    if (profile.batch) |batch| return batch.put(bytes);
    const hash = arena.blake3Multihash(bytes);
    const io = store.io;
    const link = faultio.link(&store.fault);
    const name = arena.hexName(hash);
    const shard = shardFor(io, store.dir, name[4..6]) catch |err| switch (err) {
        error.NotFound => blk: {
            try faultio.boundary(link, .parent_create);
            try store.dir.createDir(io, name[4..6], .fromMode(0o700));
            break :blk try shardFor(io, store.dir, name[4..6]);
        },
        else => return err,
    };
    defer shard.close(io);
    if (existing(io, shard, &name, bytes.len)) |object| {
        defer object.file.close(io);
        try compare(io, object.file, bytes);
        if (store.options.sync) try faultio.sync(link, io, object.file, .file_sync);
    } else |err| {
        if (err != error.NotFound) return err;
        var random: [16]u8 = undefined;
        io.random(&random);
        const stage = ".rural-stage-".* ++ std.fmt.bytesToHex(random, .lower);
        const file = try shard.createFile(io, &stage, .{ .exclusive = true, .permissions = .fromMode(0o600) });
        defer file.close(io);
        errdefer shard.deleteFile(io, &stage) catch {};
        try faultio.writeAs(link, io, file, .metadata_write, .arena, bytes, 0);
        if (store.options.sync) try faultio.sync(link, io, file, .file_sync);
        // Darwin's ordinary renamePreserve can leave a second link after
        // process loss. Use one exclusive rename on both supported targets.
        switch (faultio.visit(link, .metadata_rename)) {
            .proceed => try @import("publish_directory.zig").install(io, shard, &stage, shard, &name),
            .rename_failure => return error.AccessDenied,
            .no_space => return error.NoSpaceLeft,
            else => unreachable,
        }
    }
    if (store.options.sync) {
        try faultio.syncDir(link, io, shard, .directory_sync);
        try faultio.syncDir(link, io, store.dir, .directory_sync);
    }
    return hash;
}
