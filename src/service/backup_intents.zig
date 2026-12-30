//! Bounded profile-local backup intent ownership. Archive v2/v3 stays unchanged.
const std = @import("std");
const Io = std.Io;
pub const encoded_size = 256;
pub const capacity = 128;
const magic = "RURALBI1";
pub const State = enum(u8) { reserved = 0, captured = 1 };
pub const Intent = struct {
    incarnation: [16]u8,
    id: [16]u8,
    epoch: u64,
    logical: [32]u8,
    pub fn init(incarnation: [16]u8, epoch: u64, id: [16]u8) Intent {
        return .{ .incarnation = incarnation, .id = id, .epoch = epoch, .logical = canonicalHash() };
    }
};
pub fn canonicalHash() [32]u8 {
    var hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("backup|branch=1|arguments={}|expected_head=absent", &hash, .{});
    return hash;
}
pub const Record = struct {
    intent: Intent,
    state: State = .reserved,
    artifact_digest: [32]u8 = @splat(0),
};
pub fn encode(record: Record) ![encoded_size]u8 {
    if (record.intent.epoch == 0 or std.mem.allEqual(u8, &record.intent.incarnation, 0) or
        (record.state == .reserved and !std.mem.allEqual(u8, &record.artifact_digest, 0))) return error.BackupBindingInvalid;
    var bytes: [encoded_size]u8 = @splat(0);
    @memcpy(bytes[0..8], magic);
    std.mem.writeInt(u32, bytes[8..12], 1, .little);
    bytes[12] = @intFromEnum(record.state);
    @memcpy(bytes[16..32], &record.intent.incarnation);
    @memcpy(bytes[32..48], &record.intent.id);
    std.mem.writeInt(u64, bytes[48..56], record.intent.epoch, .little);
    @memcpy(bytes[56..88], &record.intent.logical);
    @memcpy(bytes[88..120], &record.artifact_digest);
    var hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes[0..224], &hash, .{});
    @memcpy(bytes[224..], &hash);
    return bytes;
}
pub fn decode(bytes: []const u8) !Record {
    if (bytes.len != encoded_size or !std.mem.eql(u8, bytes[0..8], magic) or
        std.mem.readInt(u32, bytes[8..12], .little) != 1 or bytes[12] > 1 or
        !std.mem.allEqual(u8, bytes[13..16], 0) or !std.mem.allEqual(u8, bytes[120..224], 0)) return error.BackupBindingInvalid;
    var hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes[0..224], &hash, .{});
    if (!std.mem.eql(u8, bytes[224..], &hash)) return error.BackupBindingInvalid;
    const record: Record = .{ .intent = .{
        .incarnation = bytes[16..32].*,
        .id = bytes[32..48].*,
        .epoch = std.mem.readInt(u64, bytes[48..56], .little),
        .logical = bytes[56..88].*,
    }, .state = @enumFromInt(bytes[12]), .artifact_digest = bytes[88..120].* };
    _ = try encode(record);
    return record;
}
pub fn matches(a: Intent, b: Intent) bool {
    return std.meta.eql(a, b);
}
const Found = struct { record: Record, stat: Io.File.Stat };
pub const Inventory = struct { count: usize = 0, found: ?Found = null };
pub const Ledger = struct {
    io: Io,
    directory: Io.Dir,
    /// Lookup is read-only: a new ledger directory is created only by an
    /// admitted reservation under the database epoch owner.
    pub fn openExisting(io: Io, profile: Io.Dir) !?Ledger {
        const dir = profile.openDir(io, "backup-intents", .{ .iterate = true, .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => return null,
            else => return error.BackupBindingInvalid,
        };
        errdefer dir.close(io);
        const stat = try dir.stat(io);
        if (stat.kind != .directory or stat.permissions.toMode() & 0o077 != 0) return error.BackupBindingInvalid;
        return .{ .io = io, .directory = dir };
    }
    pub fn init(io: Io, profile: Io.Dir) !Ledger {
        profile.createDir(io, "backup-intents", .fromMode(0o700)) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => return err,
        };
        const dir = profile.openDir(io, "backup-intents", .{ .iterate = true, .follow_symlinks = false }) catch return error.BackupBindingInvalid;
        errdefer dir.close(io);
        const stat = try dir.stat(io);
        if (stat.kind != .directory or stat.permissions.toMode() & 0o077 != 0) return error.BackupBindingInvalid;
        try syncDirectory(io, profile);
        return .{ .io = io, .directory = dir };
    }
    pub fn deinit(self: *Ledger) void {
        self.directory.close(self.io);
        self.* = undefined;
    }
    /// Includes every retained tombstone; no expiry, eviction or ID renewal.
    pub fn inventory(self: *Ledger, incarnation: [16]u8, id: [16]u8) !Inventory {
        var result: Inventory = .{};
        var it = self.directory.iterate();
        while (try it.next(self.io)) |entry| {
            if (std.mem.startsWith(u8, entry.name, ".finalizing-")) return error.BackupPublicationUnknown;
            if (!validName(entry.name)) return error.BackupBindingInvalid;
            result.count += 1;
            if (result.count > capacity) return error.BackupLimitExceeded;
            const found = try self.read(entry.name);
            var expected_name: [40]u8 = undefined;
            name(found.record.intent.id, &expected_name);
            if (!std.mem.eql(u8, entry.name, &expected_name) or
                !std.mem.eql(u8, &incarnation, &found.record.intent.incarnation)) return error.BackupBindingInvalid;
            if (std.mem.eql(u8, &id, &found.record.intent.id)) result.found = found;
        }
        return result;
    }
    /// Only the database epoch owner may call this for an absent active intent.
    pub fn reserve(self: *Ledger, intent: Intent) !void {
        const entries = try self.inventory(intent.incarnation, intent.id);
        if (entries.found != null) return error.IdempotencyConflict;
        if (entries.count == capacity) return error.BackupLimitExceeded;
        const bytes = try encode(.{ .intent = intent });
        var leaf: [40]u8 = undefined;
        name(intent.id, &leaf);
        const file = try self.directory.createFile(self.io, &leaf, .{ .read = true, .exclusive = true, .truncate = false, .permissions = .fromMode(0o600) });
        defer file.close(self.io);
        // Once dispatched, any uncertainty retains this ID's material.
        file.writePositionalAll(self.io, &bytes, 0) catch return error.BackupPublicationUnknown;
        file.sync(self.io) catch return error.BackupPublicationUnknown;
        syncDirectory(self.io, self.directory) catch return error.BackupPublicationUnknown;
    }
    pub fn finalize(self: *Ledger, intent: Intent, digest: [32]u8) !void {
        const entries = try self.inventory(intent.incarnation, intent.id);
        const original = entries.found orelse return error.BackupPublicationUnknown;
        if (!matches(original.record.intent, intent)) return error.IdempotencyConflict;
        if (original.record.state == .captured) {
            if (!std.mem.eql(u8, &original.record.artifact_digest, &digest)) return error.BackupBindingInvalid;
            var bound_name: [40]u8 = undefined;
            name(intent.id, &bound_name);
            const bound = try self.directory.openFile(self.io, &bound_name, .{ .follow_symlinks = false });
            defer bound.close(self.io);
            if (!sameFile(original.stat, try bound.stat(self.io))) return error.BackupBindingInvalid;
            bound.sync(self.io) catch return error.BackupPublicationUnknown;
            syncDirectory(self.io, self.directory) catch return error.BackupPublicationUnknown;
            return;
        }
        var leaf: [40]u8 = undefined;
        name(intent.id, &leaf);
        var stage: [44]u8 = undefined;
        @memcpy(stage[0..12], ".finalizing-");
        @memcpy(stage[12..], &std.fmt.bytesToHex(intent.id, .lower));
        const bytes = try encode(.{ .intent = intent, .state = .captured, .artifact_digest = digest });
        const file = try self.directory.createFile(self.io, &stage, .{ .read = true, .exclusive = true, .truncate = false, .permissions = .fromMode(0o600) });
        defer file.close(self.io);
        file.writePositionalAll(self.io, &bytes, 0) catch return error.BackupPublicationUnknown;
        file.sync(self.io) catch return error.BackupPublicationUnknown;
        // Bind replacement to the exact validated reservation under Recovery's
        // sole gate; never replace a changed/missing reservation.
        const now = try self.read(&leaf);
        if (!std.meta.eql(now.record, original.record) or !sameFile(now.stat, original.stat)) return error.BackupBindingInvalid;
        const protection = self.io.swapCancelProtection(.blocked);
        defer _ = self.io.swapCancelProtection(protection);
        Io.Dir.rename(self.directory, &stage, self.directory, &leaf, self.io) catch return error.BackupPublicationUnknown;
        syncDirectory(self.io, self.directory) catch return error.BackupPublicationUnknown;
    }
    fn read(self: *Ledger, leaf: []const u8) !Found {
        const file = self.directory.openFile(self.io, leaf, .{ .follow_symlinks = false }) catch return error.BackupBindingInvalid;
        defer file.close(self.io);
        const before = try file.stat(self.io);
        if (before.kind != .file or before.nlink != 1 or before.permissions.toMode() & 0o077 != 0 or before.size != encoded_size) return error.BackupBindingInvalid;
        var bytes: [encoded_size]u8 = undefined;
        if (try file.readPositionalAll(self.io, &bytes, 0) != bytes.len or !sameFile(before, try file.stat(self.io))) return error.BackupBindingInvalid;
        return .{ .record = try decode(&bytes), .stat = before };
    }
};
fn name(id: [16]u8, output: *[40]u8) void {
    @memcpy(output[0..32], &std.fmt.bytesToHex(id, .lower));
    @memcpy(output[32..], ".binding");
}
fn validName(leaf: []const u8) bool {
    if (leaf.len != 40 or !std.mem.eql(u8, leaf[32..], ".binding")) return false;
    for (leaf[0..32]) |byte| if (!(byte >= '0' and byte <= '9') and !(byte >= 'a' and byte <= 'f')) return false;
    return true;
}
fn sameFile(a: Io.File.Stat, b: Io.File.Stat) bool {
    return a.kind == b.kind and a.nlink == b.nlink and a.inode == b.inode and a.size == b.size and
        a.mtime.nanoseconds == b.mtime.nanoseconds and a.ctime.nanoseconds == b.ctime.nanoseconds;
}
fn syncDirectory(io: Io, dir: Io.Dir) !void {
    const file = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer file.close(io);
    try file.sync(io);
}
