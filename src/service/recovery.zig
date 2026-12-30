//! Sole profile backup owner. Caller authenticates before execute and joins all
//! requests before deinit; this gate is independent of application admission.
const std = @import("std");
const Database = @import("../engine/database.zig").Database;
const backup = @import("../storage/backup.zig");
const checkpoint = backup.checkpoint_fence;
pub const backup_intents = @import("backup_intents.zig");
pub const restore = @import("../storage/restore.zig");
pub const compact = @import("../storage/compact.zig");
pub const max_backup_bytes = 64 * 1024 * 1024 + backup.header_size;
pub const max_artifacts = 4;
pub const Result = struct {
    manifest: backup.Manifest,
    replayed: bool,
    name: [38]u8,
    /// Present when a fresh backup attempted a post-backup checkpoint publish.
    /// `null` on idempotent replay or compacted capture (no publish attempted).
    checkpoint_publish: ?CheckpointPublish = null,
};
pub const CheckpointPublish = union(enum) {
    ok: void,
    failed: []const u8,
};

/// Immovable during requests; allocator/Io and database outlive each execute.
pub const Recovery = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    directory: std.Io.Dir,
    profile: std.Io.Dir,
    bindings: ?backup_intents.Ledger = null,
    gate: std.Io.Mutex = .init,
    /// Fence-unknown events of fresh post-backup publications only (never
    /// replay). Recovery never touches Application counters; the Application
    /// drains this exactly once per event into checkpoint_publish_failures.
    checkpoint_unknown: std.atomic.Value(u64) = .init(0),

    pub fn init(allocator: std.mem.Allocator, io: std.Io, profile_dir: std.Io.Dir) !Recovery {
        const profile_stat = try profile_dir.stat(io);
        if (profile_stat.kind != .directory or profile_stat.permissions.toMode() & 0o077 != 0) return error.UnsafeBackupDirectory;
        profile_dir.createDir(io, "backups", .fromMode(0o700)) catch |err| switch (err) {
            error.PathAlreadyExists => {},
            else => return err,
        };
        const dir = try profile_dir.openDir(io, "backups", .{ .iterate = true, .follow_symlinks = false });
        errdefer dir.close(io);
        const stat = try dir.stat(io);
        if (stat.kind != .directory or stat.permissions.toMode() & 0o077 != 0) return error.UnsafeBackupDirectory;
        const parent_file = try profile_dir.openFile(io, ".", .{ .allow_directory = true });
        defer parent_file.close(io);
        try parent_file.sync(io);
        const profile = try profile_dir.openDir(io, ".", .{ .follow_symlinks = false });
        return .{ .allocator = allocator, .io = io, .directory = dir, .profile = profile };
    }

    pub fn deinit(self: *Recovery) void {
        if (self.bindings) |*ledger| ledger.deinit();
        self.profile.close(self.io);
        self.directory.close(self.io);
        self.* = undefined;
    }

    pub fn execute(self: *Recovery, database: *Database, request_id: [16]u8) !Result {
        if (!self.gate.tryLock()) return error.BackupBusy;
        defer self.gate.unlock(self.io);
        var name: [38]u8 = undefined;
        const hex = std.fmt.bytesToHex(request_id, .lower);
        @memcpy(name[0..32], &hex);
        @memcpy(name[32..], ".rural");
        const entries = try self.inventory(&name);
        if (entries.exists) {
            const manifest = try backup.inspectAndSync(self.allocator, self.io, self.directory, &name, database.store_id, database.options.journal.max_payload, max_backup_bytes);
            if (walReady(database)) _ = try fenceCheckpoint(self.allocator, database, null);
            return .{ .manifest = manifest, .replayed = true, .name = name, .checkpoint_publish = null };
        }
        return self.createLocked(database, name);
    }

    /// Online backup lifetime is bound to an explicit immutable caller intent;
    /// the Application supplies current owner/session authority on every call.
    pub fn executeBound(self: *Recovery, database: *Database, intent: backup_intents.Intent) !Result {
        // Paged archives have no qualified backup epoch/reservation authority.
        // Refuse even replay before creating or mutating any ledger state.
        if (database.backend == .paged) return error.UnsupportedNativeOperation;
        const current_owner = try database.status();
        if (current_owner.recovery_required) return error.RecoveryRequired;
        if (!std.mem.eql(u8, &intent.incarnation, &current_owner.store_id)) return error.WrongStore;
        if (intent.epoch == 0) return error.WrongEpoch;
        if (!self.gate.tryLock()) return error.BackupBusy;
        defer self.gate.unlock(self.io);
        if (self.bindings == null) self.bindings = try backup_intents.Ledger.openExisting(self.io, self.profile);
        const bound: backup_intents.Inventory = if (self.bindings) |*ledger| try ledger.inventory(intent.incarnation, intent.id) else .{};
        var name: [38]u8 = undefined;
        @memcpy(name[0..32], &std.fmt.bytesToHex(intent.id, .lower));
        @memcpy(name[32..], ".rural");
        if (bound.found) |found| if (!backup_intents.matches(found.record.intent, intent)) return error.IdempotencyConflict;
        if (!std.mem.eql(u8, &intent.logical, &backup_intents.canonicalHash())) return error.InvalidRequest;
        const artifacts = try self.inventory(&name);
        if (bound.found) |found| {
            if (!artifacts.exists) return error.BackupPublicationUnknown;
            const manifest = try backup.inspectAndSync(self.allocator, self.io, self.directory, &name, database.store_id, database.options.journal.max_payload, max_backup_bytes);
            const digest = try self.artifactDigest(&name);
            if (found.record.state == .captured and !std.mem.eql(u8, &digest, &found.record.artifact_digest)) return error.BackupBindingInvalid;
            // Complete a previously uncertain publication without recapturing;
            // captured records also resync their own durable binding boundary.
            if (walReady(database)) _ = try fenceCheckpoint(self.allocator, database, null);
            try self.bindings.?.finalize(intent, digest);
            return .{ .manifest = manifest, .replayed = true, .name = name, .checkpoint_publish = null };
        }
        if (artifacts.exists) return error.BackupBindingUnbound;
        if (artifacts.count == max_artifacts) return error.BackupQuotaExceeded;
        if (bound.count == backup_intents.capacity) return error.BackupLimitExceeded;
        var reservation: Reservation = .{ .owner = self, .intent = intent };
        try database.reserveBackupIntent(intent.incarnation, intent.epoch, .{ .context = &reservation, .reserve = Reservation.reserve });
        // Only a reservation admitted by this exact invocation may start new
        // capture. Restart with a missing final cannot recover that fact.
        const captured = self.createLocked(database, name) catch return error.BackupPublicationUnknown;
        const digest = self.artifactDigest(&name) catch return error.BackupPublicationUnknown;
        try self.bindings.?.finalize(intent, digest);
        return captured;
    }
    const Reservation = struct {
        owner: *Recovery,
        intent: backup_intents.Intent,
        fn reserve(context: *anyopaque) anyerror!void {
            const self: *Reservation = @ptrCast(@alignCast(context));
            if (self.owner.bindings == null) self.owner.bindings = try backup_intents.Ledger.init(self.owner.io, self.owner.profile);
            try self.owner.bindings.?.reserve(self.intent);
        }
    };
    fn createLocked(self: *Recovery, database: *Database, name: [38]u8) !Result {
        const entries = try self.inventory(&name);
        if (entries.exists) return error.BackupPublicationUnknown;
        if (entries.count == max_artifacts) return error.BackupQuotaExceeded;
        const manifest = try backup.create(self.allocator, self.io, database, self.directory, &name, .{ .max_backup_bytes = max_backup_bytes });
        // Retained-history checkpoint after a successful backup. A publish
        // failure does not undo the backup; reopen still has full-journal
        // recovery until a later successful publish. Failures are counted in
        // service status rather than swallowed.
        var nonce: [16]u8 = undefined;
        @memcpy(&nonce, name[0..16]);
        // A compacted journal requires CURRENT to keep its original base identity.
        // Publishing a newer generation alone would make source reopen fail.
        var intended: ?checkpoint.Current = null;
        const checkpoint_publish: ?CheckpointPublish = if (!walReady(database)) null else if (database.publishCheckpointReporting(&nonce, &intended)) |_|
            .ok
        else |err| switch (err) {
            // Unknown stays unknown until this call's own fence finishes.
            // Only this call's exact intended CURRENT is success; a valid
            // prior generation is not. A later replay keeps checkpoint_publish null.
            error.CheckpointPublicationUnknown => if (intended) |want| switch (fenceCheckpoint(self.allocator, database, want) catch |fence_err| {
                // Unknown stays unknown (BackupPublicationUnknown); record one event.
                _ = self.checkpoint_unknown.fetchAdd(1, .monotonic);
                return fence_err;
            }) {
                .selected => .ok,
                .previous => .{ .failed = "checkpoint_not_selected_after_fence" },
                .absent => .{ .failed = "checkpoint_absent_after_fence" },
            } else .{ .failed = "checkpoint_identity_missing" },
            // this call's CURRENT is durable and selected; only the
            // deletion of older generations is not durable. Reported by name
            // (counted in service status), never as plain ok; the next publish
            // redoes the cleanup.
            error.CheckpointCleanupNotDurable => .{ .failed = "checkpoint_cleanup_not_durable" },
            else => .{ .failed = @errorName(err) },
        };
        return .{
            .manifest = manifest,
            .replayed = false,
            .name = name,
            .checkpoint_publish = checkpoint_publish,
        };
    }

    fn artifactDigest(self: *Recovery, name: []const u8) ![32]u8 {
        const file = try self.directory.openFile(self.io, name, .{ .follow_symlinks = false });
        defer file.close(self.io);
        const before = try file.stat(self.io);
        try backup.validateFileStat(before);
        if (before.size > max_backup_bytes) return error.BackupLimitExceeded;
        var digest = std.crypto.hash.sha2.Sha256.init(.{});
        var buffer: [4096]u8 = undefined;
        var offset: u64 = 0;
        while (offset < before.size) {
            const n = try file.readPositionalAll(self.io, buffer[0..@intCast(@min(buffer.len, before.size - offset))], offset);
            if (n == 0) return error.BackupBindingInvalid;
            digest.update(buffer[0..n]);
            offset += n;
        }
        const after = try file.stat(self.io);
        try backup.validateFileStat(after);
        if (before.inode != after.inode or before.size != after.size or before.mtime.nanoseconds != after.mtime.nanoseconds or
            before.ctime.nanoseconds != after.ctime.nanoseconds) return error.BackupBindingInvalid;
        var hash: [32]u8 = undefined;
        digest.final(&hash);
        return hash;
    }

    fn inventory(self: *Recovery, name: []const u8) !struct { count: usize, exists: bool } {
        var count: usize = 0;
        var total: u64 = 0;
        var exists = false;
        var it = self.directory.iterate();
        while (try it.next(self.io)) |entry| {
            const staging = std.mem.startsWith(u8, entry.name, ".rural-backup-staging-");
            const leaf = if (staging) entry.name[".rural-backup-staging-".len..] else entry.name;
            if (!validName(leaf)) return error.UnsafeBackupEntry;
            const stat = try self.directory.statFile(self.io, entry.name, .{ .follow_symlinks = false });
            try backup.validateFileStat(stat);
            if (stat.size > max_backup_bytes) return error.BackupLimitExceeded;
            count += 1;
            total = try std.math.add(u64, total, stat.size);
            if (count > max_artifacts or total > max_artifacts * max_backup_bytes) return error.BackupLimitExceeded;
            if (std.mem.eql(u8, leaf, name)) {
                if (staging) return error.PathAlreadyExists;
                exists = true;
            }
        }
        return .{ .count = count, .exists = exists };
    }
};

fn walReady(database: *const Database) bool {
    return switch (database.backend) {
        .paged => false,
        .wal => |wal| wal.journal.base_sequence == 0,
    };
}

/// Store fence on database.io. Sync order is the open journal file, then the
/// generation image, generation manifest, CURRENT, and the store directory.
/// The journal handle is already open, so that step is not a named open.
/// `intended` is this call's exact CURRENT (null on replay paths, which
/// discard the classification). Identity and manifest validation precede the
/// first sync of the selected generation; validation failure stays unknown.
const Fence = enum { selected, previous, absent };
fn fenceCheckpoint(allocator: std.mem.Allocator, database: *Database, intended: ?checkpoint.Current) !Fence {
    const io = database.io;
    const journal = &database.backend.wal.journal;
    journal.file.sync(io) catch return error.BackupPublicationUnknown;
    const current = checkpoint.tryReadCurrent(allocator, io, journal.dir) catch return error.BackupPublicationUnknown;
    if (current) |decoded| {
        const own = if (intended) |want| std.meta.eql(decoded, want) else false;
        if (own) checkpoint.verifySelectedManifest(allocator, io, journal.dir, decoded) catch return error.BackupPublicationUnknown;
        const image_name = checkpoint.generationName("checkpoint-", decoded.generation);
        const manifest_name = checkpoint.generationName("manifest-", decoded.generation);
        syncLeaf(io, journal.dir, &image_name) catch return error.BackupPublicationUnknown;
        syncLeaf(io, journal.dir, &manifest_name) catch return error.BackupPublicationUnknown;
        syncLeaf(io, journal.dir, "CURRENT") catch return error.BackupPublicationUnknown;
        syncStore(io, journal.dir) catch return error.BackupPublicationUnknown;
        return if (own) .selected else .previous;
    }
    syncStore(io, journal.dir) catch return error.BackupPublicationUnknown;
    return .absent;
}

fn syncLeaf(io: std.Io, dir: std.Io.Dir, name: []const u8) !void {
    const file = try dir.openFile(io, name, .{ .follow_symlinks = false });
    defer file.close(io);
    try file.sync(io);
}

fn syncStore(io: std.Io, dir: std.Io.Dir) !void {
    const descriptor = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer descriptor.close(io);
    try descriptor.sync(io);
}

fn validName(name: []const u8) bool {
    if (name.len != 38 or !std.mem.eql(u8, name[32..], ".rural")) return false;
    for (name[0..32]) |byte| if (!(byte >= '0' and byte <= '9') and !(byte >= 'a' and byte <= 'f')) return false;
    return true;
}
