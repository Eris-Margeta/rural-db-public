//! Restore only admits a checked backup into a newly created empty directory.
//! It deliberately restores no runtime credentials, scheduled jobs, or effects.

const std = @import("std");
const backup = @import("backup.zig");
const database = @import("../engine/database.zig");
const journal = @import("journal.zig");
const checkpoint = @import("checkpoint.zig");
const frame = @import("frame.zig");
const state = @import("../engine/state.zig");
const image_dto = @import("../engine/checkpoint_image.zig");
const store_limits = @import("store_limits.zig");
const faultio = @import("grove_fault_io.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const Result = struct { manifest: backup.Manifest, database: database.Database };

/// Private replay copy kept inside the published destination. It holds the
/// source-identity journal/checkpoint that was replayed before the rebind; it is
/// provenance only and is never opened, retagged or replayed after restore.
pub const replay_dir_name = ".rural-restore-replay";
/// Records an opted-in removal of `replay_dir_name` (written before the delete).
pub const replay_log_name = "restore-replay.log";

/// Restore behaviour switches. Destructive cleanup is off by default
/// (default-off destructive behaviour); the caller decides to enable it.
pub const RestoreOptions = struct {
    /// Remove the private replay copy from staging before publication, logging
    /// it first. A failed removal is logged and does not fail the restore; a
    /// log or staging-directory write or sync that fails does.
    remove_replay_copy: bool = false,
    /// R-12 test-only fault seam (zero size in release builds). The replay-copy
    /// removal visits Point.directory_sync (staging directory) and
    /// Point.file_sync (anomaly log line).
    fault: faultio.Link = faultio.none,
};

pub fn intoNewDirectory(
    allocator: Allocator,
    io: Io,
    parent: Io.Dir,
    backup_name: []const u8,
    destination_name: []const u8,
    options: database.Options,
    max_backup_bytes: usize,
) !Result {
    return intoNewDirectoryFrom(allocator, io, parent, backup_name, parent, destination_name, options, max_backup_bytes);
}

pub fn intoNewDirectoryFrom(
    allocator: Allocator,
    io: Io,
    source_parent: Io.Dir,
    backup_name: []const u8,
    parent: Io.Dir,
    destination_name: []const u8,
    options: database.Options,
    max_backup_bytes: usize,
) !Result {
    return intoNewDirectoryWith(allocator, io, source_parent, backup_name, parent, destination_name, options, max_backup_bytes, .{});
}

pub fn intoNewDirectoryWith(
    allocator: Allocator,
    io: Io,
    source_parent: Io.Dir,
    backup_name: []const u8,
    parent: Io.Dir,
    destination_name: []const u8,
    options: database.Options,
    max_backup_bytes: usize,
    restore_options: RestoreOptions,
) !Result {
    try backup.validateLeafName(destination_name);
    const artifact = try backup.readValidated(allocator, io, source_parent, backup_name, options.journal.max_payload, max_backup_bytes);
    defer allocator.free(artifact.bytes);
    const manifest = artifact.manifest;
    const journal_bytes = artifact.journal_image;
    if (journal_bytes.len > options.journal.max_log_bytes) return error.BackupExceedsStoreLimit;
    const staging = try std.fmt.allocPrint(allocator, ".rural-restore-staging-{s}", .{destination_name});
    defer allocator.free(staging);
    try backup.validateLeafName(staging);
    // Only this exclusive staging directory belongs to this invocation.
    try parent.createDir(io, staging, .fromMode(0o700));
    var published = false;
    errdefer if (!published) {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        parent.deleteTree(io, staging) catch {};
    };
    const staging_dir = try parent.openDir(io, staging, .{ .follow_symlinks = false });
    defer staging_dir.close(io);
    // The private replay lives in a subdirectory, so the rebound store is written
    // beside it and the staging directory itself is published: nothing is left
    // under the staging name and nothing is deleted on the normal path.
    try staging_dir.createDir(io, replay_dir_name, .fromMode(0o700));
    const destination = try staging_dir.openDir(io, replay_dir_name, .{ .follow_symlinks = false });
    defer destination.close(io);
    if (artifact.current.len != 0) {
        const selected = try checkpoint.decodeManifest(artifact.checkpoint_manifest);
        const image_name = checkpoint.generationName("checkpoint-", selected.identity.generation);
        const manifest_name = checkpoint.generationName("manifest-", selected.identity.generation);
        try writeSection(io, destination, &image_name, artifact.image);
        try writeSection(io, destination, &manifest_name, artifact.checkpoint_manifest);
        try writeSection(io, destination, "CURRENT", artifact.current);
    }
    var output = try destination.createFile(io, journal.file_name, .{
        .read = true,
        .truncate = false,
        .exclusive = true,
        .permissions = .fromMode(0o600),
    });
    defer output.close(io);
    try output.writePositionalAll(io, journal_bytes, 0);
    try output.sync(io);
    // Persist the source store's table cap before open so default caller options
    // cannot replace it. Legacy v1 backups carry the default.
    try store_limits.write(io, destination, manifest.max_receipts);
    try syncDirectory(destination, io);
    try syncDirectory(staging_dir, io);
    try syncDirectory(parent, io);

    // Opening replays from the just-published journal and creates a fresh local
    // lock. No credential or job state exists in this storage representation.
    var restored = try database.Database.open(allocator, io, staging_dir, replay_dir_name, .{
        .journal = .{ .max_payload = options.journal.max_payload, .max_log_bytes = options.journal.max_log_bytes, .create_if_missing = false, .sync_mode = options.journal.sync_mode },
        .state = options.state,
    });
    var open = true;
    defer if (open) restored.close();
    const status = try restored.status();
    if (!std.mem.eql(u8, &status.store_id, &manifest.store_id) or status.sequence != manifest.last_sequence)
        return error.RestoreReplayMismatch;
    var capture = try restored.captureCheckpoint();
    defer capture.deinit();
    var owned_image = try capture.engine.exportCheckpoint(allocator, image_dto.default_max_bytes);
    defer owned_image.deinit();
    const next_floor = std.math.add(u64, owned_image.image.sequence, 1) catch return error.SequenceExhausted;
    var fresh_id: [16]u8 = undefined;
    try io.randomSecure(&fresh_id);
    if (std.mem.allEqual(u8, &fresh_id, 0) or std.mem.eql(u8, &fresh_id, &manifest.store_id)) return error.InvalidStoreId;
    owned_image.image.receipts = &.{};
    owned_image.image.receipt_epochs = .{};
    owned_image.image.receipt_sequence_floor = next_floor;
    if (owned_image.image.profile_anchor) |anchor|
        owned_image.image.profile_anchor = state.profileAnchor(fresh_id, anchor[24..40].*);
    // Re-import before any rebound output: the current verifier admits only a
    // complete empty suffix above the conserved branch/domain timeline.
    var verified = try state.Engine.importCheckpoint(allocator, options.state, &owned_image.image, image_dto.default_max_bytes);
    defer verified.deinit();
    restored.close();
    open = false;
    try writeRebound(allocator, io, staging_dir, &owned_image.image, fresh_id, manifest.max_receipts, options);
    if (restore_options.remove_replay_copy) try removeReplayCopy(io, staging_dir, manifest, restore_options.fault);
    try @import("publish_directory.zig").install(io, parent, staging, parent, destination_name);
    published = true;
    syncDirectory(parent, io) catch return error.RestorePublicationUnknown;
    const reopened = database.Database.open(allocator, io, parent, destination_name, .{
        .journal = .{ .max_payload = options.journal.max_payload, .max_log_bytes = options.journal.max_log_bytes, .create_if_missing = false, .sync_mode = options.journal.sync_mode },
        .state = options.state,
    }) catch return error.RestorePublicationUnknown;
    return .{ .manifest = manifest, .database = reopened };
}

fn writeRebound(allocator: Allocator, io: Io, dir: Io.Dir, image: *const image_dto.Image, store_id: [16]u8, receipt_cap: usize, options: database.Options) !void {
    if (image.sequence == 0) {
        // An empty source has no committed state to checkpoint, and a compact
        // header cannot carry base 0 (journal.zig rejects it). A version-2
        // header with the fresh identity is exactly an empty store under the
        // new admission identity: no receipts and receipt floor 1 (= 0 + 1).
        var empty = [_]u8{0} ** journal.file_header_payload_v2;
        @memcpy(empty[0..8], "RURALJNL");
        std.mem.writeInt(u32, empty[8..12], journal.file_version, .little);
        @memcpy(empty[16..32], &store_id);
        const empty_header = try frame.encode(allocator, .{ .kind = .catalog, .sequence = 0, .payload = &empty }, empty.len);
        defer allocator.free(empty_header);
        try writeSection(io, dir, journal.file_name, empty_header);
        try store_limits.write(io, dir, receipt_cap);
        try syncDirectory(dir, io);
        return;
    }
    var payload = [_]u8{0} ** journal.file_header_payload_v3;
    @memcpy(payload[0..8], "RURALJNL");
    std.mem.writeInt(u32, payload[8..12], journal.file_version_compact, .little);
    @memcpy(payload[16..32], &store_id);
    std.mem.writeInt(u64, payload[32..40], image.sequence, .little);
    std.mem.writeInt(u64, payload[40..48], journal.file_header_size_v3, .little);
    const header = try frame.encode(allocator, .{ .kind = .catalog, .sequence = 0, .payload = &payload }, payload.len);
    defer allocator.free(header);
    try writeSection(io, dir, journal.file_name, header);
    try store_limits.write(io, dir, receipt_cap);
    const identity: checkpoint.Identity = .{ .store_id = store_id, .generation = 1, .sequence = image.sequence, .journal_offset = journal.file_header_size_v3, .prefix_sha256 = blk: {
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(header, &digest, .{});
        break :blk digest;
    } };
    const limits: checkpoint.Limits = .{ .max_branches = options.state.max_branches, .max_receipts = receipt_cap + 3, .max_records_per_branch = options.state.max_records_per_branch, .max_key_bytes = options.state.max_key_bytes, .max_value_bytes = options.state.max_value_bytes, .max_frame_payload = options.journal.max_payload, .max_suffix_bytes = options.journal.max_log_bytes };
    const encoded = try checkpoint.encodeImage(allocator, image, identity, limits);
    defer allocator.free(encoded);
    _ = try checkpoint.publish(allocator, io, dir, encoded, identity, "restoreRebind", limits);
    try syncDirectory(dir, io);
}

/// Opt-in only. Logs durably before deleting the invocation-owned replay copy.
/// A failed delete is logged (best effort) and returned, so the restore fails
/// and the caller's errdefer removes the staging tree. Sync failure: the staging tree is
/// what gets published, so a log line or staging directory that cannot be made
/// durable fails the restore; the caller's errdefer removes the staging tree
/// and nothing is published.
fn removeReplayCopy(io: Io, staging_dir: Io.Dir, manifest: backup.Manifest, fault: faultio.Link) !void {
    var line: [160]u8 = undefined;
    const hex = std.fmt.bytesToHex(manifest.store_id, .lower);
    const record = try std.fmt.bufPrint(&line, "remove {s} source_store={s} source_sequence={d}\n", .{ replay_dir_name, &hex, manifest.last_sequence });
    try writeSection(io, staging_dir, replay_log_name, record);
    // a failed delete is an error of the restore (staging is discarded by the caller), never log-only.
    // The R-12 seam can fail the delete (`roll_remove` + `sync_failure`) without touching the tree.
    const removed: anyerror!void = switch (faultio.visit(fault, .roll_remove)) {
        .proceed => staging_dir.deleteTree(io, replay_dir_name),
        .sync_failure => error.InputOutput,
        else => @panic("invalid restore remove action"),
    };
    removed catch |err| {
        appendLog(io, staging_dir, "anomaly removal-failed copy-kept\n", fault) catch {};
        return err;
    };
    // Both the unlinks and the log file's directory entry need this sync.
    try syncFault(fault, .directory_sync, staging_dir, io);
}

fn appendLog(io: Io, dir: Io.Dir, text: []const u8, fault: faultio.Link) !void {
    const file = try dir.openFile(io, replay_log_name, .{ .mode = .read_write });
    defer file.close(io);
    const size = (try file.stat(io)).size;
    try file.writePositionalAll(io, text, size);
    switch (faultio.visit(fault, .file_sync)) {
        .proceed => try file.sync(io),
        .sync_failure => return error.InputOutput,
        else => @panic("invalid restore sync action"),
    }
}

/// `syncDirectory` behind the R-12 fault seam; `sync_failure` returns the
/// native InputOutput error without syncing.
fn syncFault(fault: faultio.Link, point: faultio.Point, dir: Io.Dir, io: Io) !void {
    switch (faultio.visit(fault, point)) {
        .proceed => return syncDirectory(dir, io),
        .sync_failure => return error.InputOutput,
        else => @panic("invalid restore sync action"),
    }
}

fn syncDirectory(dir: Io.Dir, io: Io) !void {
    const descriptor = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer descriptor.close(io);
    try descriptor.sync(io);
}

fn writeSection(io: Io, dir: Io.Dir, name: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, name, .{ .read = true, .truncate = false, .exclusive = true, .permissions = .fromMode(0o600) });
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
    try file.sync(io);
}

test {
    _ = @import("sync_error_test.zig");
}
