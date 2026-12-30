//! Versioned, checksum-protected capture of a Database journal.
//! Runtime credentials, sockets, jobs, and external-effect state are never
//! represented here: this file contains only the validated durable journal.
//! The writer gate covers the budget check and the prefix freeze. The image
//! is streamed afterward, through a fixed buffer, without that gate.

const std = @import("std");
const database = @import("../engine/database.zig");
const frame = @import("frame.zig");
const journal = @import("journal.zig");
const checkpoint = @import("checkpoint.zig");
const store_limits = @import("store_limits.zig");

/// Storage-facade surface for the service-recovery checkpoint publication fence
/// (GAP-REC-FENCE). src/service/recovery.zig may reach storage only through the
/// storage facade; these are plain aliases.
pub const checkpoint_fence = struct {
    pub const Current = checkpoint.Current;
    pub const tryReadCurrent = checkpoint.tryReadCurrent;
    pub const verifySelectedManifest = checkpoint.verifySelectedManifest;
    pub const generationName = checkpoint.generationName;
};
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const magic = "RURALBK1";
pub const format_version: u32 = 2;
pub const format_version_v1: u32 = 1;
pub const header_size_v1 = magic.len + 4 + 8 + 16 + 8 + 32;
pub const header_size = header_size_v1 + 4;
pub const format_version_v3: u32 = 3;
pub const header_size_v3: usize = 256;

pub const Manifest = struct {
    store_id: journal.StoreId,
    last_sequence: u64,
    journal_bytes: u64,
    checksum: [32]u8,
    /// Durable receipt/result table cap from the source store (`table.limits`).
    max_receipts: usize,
};

pub const Options = struct {
    /// Maximum complete artifact size, including its framing header.
    max_backup_bytes: usize,
};

/// Freezes a consistent journal prefix under Database's writer gate, streams
/// that prefix without the gate, and publishes it by no-replace rename only
/// after the staging file is synced.
pub fn create(
    allocator: Allocator,
    io: Io,
    source: *database.Database,
    parent: Io.Dir,
    backup_name: []const u8,
    options: Options,
) !Manifest {
    if (source.backend == .paged) return error.UnsupportedNativeOperation;
    try validateLeafName(backup_name);
    // A standalone compacted journal needs CURRENT. A rolled journal with
    // segment one still present can stream the complete logical prefix.
    const compacted = blk: {
        try source.writer_mutex.lock(source.io);
        defer source.writer_mutex.unlock(source.io);
        const log = &source.backend.wal.journal;
        break :blk log.segment == 1 and log.first_segment == 1 and log.base_sequence != 0;
    };
    if (compacted) return createCheckpoint(allocator, io, source, parent, backup_name, options);
    if (options.max_backup_bytes < header_size) return error.BackupLimitExceeded;
    source.last_capture_hold_ns.store(0, .monotonic);
    // Budget before any staging file. The image itself is streamed later.
    _ = source.admitLogCapture(options.max_backup_bytes - header_size) catch |err| switch (err) {
        error.LogLimitExceeded => return error.BackupLimitExceeded,
        else => return err,
    };

    const staging_name = try std.fmt.allocPrint(allocator, ".rural-backup-staging-{s}", .{backup_name});
    defer allocator.free(staging_name);
    try validateLeafName(staging_name);
    var file = try parent.createFile(io, staging_name, .{
        .read = true,
        .truncate = false,
        .exclusive = true,
        .permissions = .fromMode(0o600),
    });
    var published = false;
    errdefer if (!published) {
        // This operation exclusively created the staging path. Preserve the
        // original failure if cleanup itself fails; never touch the final path.
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        parent.deleteFile(io, staging_name) catch {};
    };
    defer file.close(io);

    const copied = source.copyLogBounded(options.max_backup_bytes - header_size, file, header_size) catch |err| switch (err) {
        error.LogLimitExceeded => return error.BackupLimitExceeded,
        else => return err,
    };
    const manifest: Manifest = .{
        .store_id = copied.store_id,
        .last_sequence = copied.last_sequence,
        .journal_bytes = copied.journal_bytes,
        .checksum = copied.checksum,
        .max_receipts = source.options.state.max_receipts,
    };
    var header: [header_size]u8 = undefined;
    encodeHeader(&header, manifest);
    try file.writePositionalAll(io, &header, 0);
    try file.sync(io);
    try Io.Dir.renamePreserve(parent, staging_name, parent, backup_name, io);
    published = true;
    syncDirectory(parent, io) catch return error.BackupPublicationUnknown;
    return manifest;
}

/// Owned validated artifact; the caller releases bytes with its allocator.
pub const Artifact = struct {
    bytes: []u8,
    manifest: Manifest,
    current: []const u8 = &.{},
    checkpoint_manifest: []const u8 = &.{},
    image: []const u8 = &.{},
    journal_image: []const u8,
};

fn digest(bytes: []const u8) [32]u8 {
    var value: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &value, .{});
    return value;
}

// Framing validation has no caller branch configuration. Bound DTO counts by
// the byte budget; Database.open remains the semantic configured-limits owner.
// This avoids silently lowering a source's supported non-default branch cap.
fn imageLimits(max_receipts: usize, max_payload: usize, maximum: usize) checkpoint.Limits {
    return .{ .max_image_bytes = @min(maximum, checkpoint.max_image_bytes), .max_branches = maximum / 45, .max_receipts = max_receipts, .max_records_per_branch = maximum / 8, .max_key_bytes = maximum, .max_value_bytes = maximum, .max_suffix_bytes = maximum, .max_frame_payload = max_payload };
}

/// Pin CURRENT and its immutable generation against checkpoint pruning. This
/// gate is separate from writer admission; journal streaming admits appends.
fn createCheckpoint(allocator: Allocator, io: Io, source: *database.Database, parent: Io.Dir, name: []const u8, options: Options) !Manifest {
    if (options.max_backup_bytes < header_size_v3 + checkpoint.current_size + 160) return error.BackupLimitExceeded;
    try source.checkpoint_mutex.lock(io);
    defer source.checkpoint_mutex.unlock(io);
    const current_bytes = try readSection(allocator, io, source.backend.wal.journal.dir, "CURRENT", checkpoint.current_size);
    defer allocator.free(current_bytes);
    const current = try checkpoint.decodeCurrent(current_bytes);
    const manifest_name = checkpoint.generationName("manifest-", current.generation);
    const manifest_bytes = try readSection(allocator, io, source.backend.wal.journal.dir, &manifest_name, checkpoint.manifest_size);
    defer allocator.free(manifest_bytes);
    const selected = try checkpoint.decodeManifest(manifest_bytes);
    const image_name = checkpoint.generationName("checkpoint-", current.generation);
    const overhead = header_size_v3 + checkpoint.current_size + manifest_bytes.len;
    if (overhead > options.max_backup_bytes) return error.BackupLimitExceeded;
    const image_max = @min(options.max_backup_bytes - overhead, checkpoint.max_image_bytes);
    const image = try readSection(allocator, io, source.backend.wal.journal.dir, &image_name, image_max);
    defer allocator.free(image);
    try validateCheckpoint(allocator, current_bytes, manifest_bytes, image, source.store_id, source.options.state.max_receipts, source.options.journal.max_payload, options.max_backup_bytes);
    if (selected.identity.sequence != source.backend.wal.journal.base_sequence or selected.identity.journal_offset != source.backend.wal.journal.base_offset)
        return error.BackupManifestMismatch;
    const offset = std.math.add(usize, overhead, image.len) catch return error.BackupLimitExceeded;
    if (offset > options.max_backup_bytes) return error.BackupLimitExceeded;
    _ = source.admitLogCapture(options.max_backup_bytes - offset) catch |err| switch (err) {
        error.LogLimitExceeded => return error.BackupLimitExceeded,
        else => return err,
    };
    const staging = try std.fmt.allocPrint(allocator, ".rural-backup-staging-{s}", .{name});
    defer allocator.free(staging);
    var file = try parent.createFile(io, staging, .{ .read = true, .truncate = false, .exclusive = true, .permissions = .fromMode(0o600) });
    defer file.close(io);
    var published = false;
    errdefer if (!published) {
        const protection = io.swapCancelProtection(.blocked);
        defer _ = io.swapCancelProtection(protection);
        parent.deleteFile(io, staging) catch {};
    };
    try file.writePositionalAll(io, current_bytes, header_size_v3);
    try file.writePositionalAll(io, manifest_bytes, header_size_v3 + checkpoint.current_size);
    try file.writePositionalAll(io, image, overhead);
    const copied = source.copyLogBounded(options.max_backup_bytes - offset, file, offset) catch |err| switch (err) {
        error.LogLimitExceeded => return error.BackupLimitExceeded,
        else => return err,
    };
    const manifest: Manifest = .{ .store_id = copied.store_id, .last_sequence = copied.last_sequence, .journal_bytes = copied.journal_bytes, .checksum = copied.checksum, .max_receipts = source.options.state.max_receipts };
    var header: [header_size_v3]u8 = .{0} ** header_size_v3;
    var base: [header_size]u8 = undefined;
    encodeHeader(&base, manifest);
    @memcpy(header[0..header_size], &base);
    std.mem.writeInt(u32, header[8..12], format_version_v3, .little);
    std.mem.writeInt(u32, header[80..84], checkpoint.current_size, .little);
    std.mem.writeInt(u32, header[84..88], @intCast(manifest_bytes.len), .little);
    std.mem.writeInt(u64, header[88..96], image.len, .little);
    @memcpy(header[96..128], &digest(current_bytes));
    @memcpy(header[128..160], &digest(manifest_bytes));
    @memcpy(header[160..192], &digest(image));
    try file.writePositionalAll(io, &header, 0);
    try file.sync(io);
    try Io.Dir.renamePreserve(parent, staging, parent, name, io);
    published = true;
    syncDirectory(parent, io) catch return error.BackupPublicationUnknown;
    return manifest;
}

fn readSection(allocator: Allocator, io: Io, dir: Io.Dir, name: []const u8, maximum: usize) ![]u8 {
    const file = try dir.openFile(io, name, .{ .mode = .read_only, .allow_directory = false, .follow_symlinks = false });
    defer file.close(io);
    const before = try file.stat(io);
    try validateFileStat(before);
    if (before.size > maximum) return error.BackupLimitExceeded;
    const size = std.math.cast(usize, before.size) orelse return error.BackupLimitExceeded;
    const bytes = try allocator.alloc(u8, size);
    errdefer allocator.free(bytes);
    if (try file.readPositionalAll(io, bytes, 0) != size) return error.BackupChangedDuringRead;
    const after = try file.stat(io);
    try validateFileStat(after);
    if (before.size != after.size or before.mtime.nanoseconds != after.mtime.nanoseconds or before.ctime.nanoseconds != after.ctime.nanoseconds)
        return error.BackupChangedDuringRead;
    return bytes;
}

fn validateCheckpoint(allocator: Allocator, current_bytes: []const u8, manifest_bytes: []const u8, image_bytes: []const u8, store_id: journal.StoreId, max_receipts: usize, max_payload: usize, maximum: usize) !void {
    const current = try checkpoint.decodeCurrent(current_bytes);
    const selected = try checkpoint.decodeManifest(manifest_bytes);
    if (!std.mem.eql(u8, &current.store_id, &store_id) or !std.mem.eql(u8, &selected.identity.store_id, &store_id) or
        current.generation != selected.identity.generation or !std.mem.eql(u8, &current.manifest_sha256, &digest(manifest_bytes)) or
        selected.image_length != image_bytes.len or !std.mem.eql(u8, &selected.image_sha256, &digest(image_bytes))) return error.BackupManifestMismatch;
    var image = try checkpoint.decodeImage(allocator, image_bytes, imageLimits(max_receipts, max_payload, maximum));
    defer image.deinit();
    if (!std.meta.eql(image.identity, selected.identity)) return error.BackupManifestMismatch;
}

pub fn validateFileStat(stat: Io.File.Stat) !void {
    if (stat.kind != .file or stat.nlink != 1 or stat.permissions.toMode() & 0o077 != 0)
        return error.UnsafeBackupFile;
}

fn readFile(allocator: Allocator, io: Io, file: Io.File, max_payload: usize, maximum: usize) !Artifact {
    const before = try file.stat(io);
    try validateFileStat(before);
    if (before.size > maximum) return error.BackupLimitExceeded;
    const size = std.math.cast(usize, before.size) orelse return error.BackupLimitExceeded;
    if (size < header_size_v1) return error.TruncatedBackup;
    const bytes = try allocator.alloc(u8, size);
    errdefer allocator.free(bytes);
    if (try file.readPositionalAll(io, bytes, 0) != size) return error.BackupChangedDuringRead;
    const after = try file.stat(io);
    try validateFileStat(after);
    if (before.size != after.size or before.mtime.nanoseconds != after.mtime.nanoseconds or before.ctime.nanoseconds != after.ctime.nanoseconds)
        return error.BackupChangedDuringRead;
    const version = std.mem.readInt(u32, bytes[8..12], .little);
    const framed: usize = switch (version) {
        format_version => header_size,
        format_version_v3 => header_size_v3,
        else => return error.UnsupportedBackupVersion,
    };
    // A v2 artifact has the journal immediately after the common header.
    if (version == format_version_v3 and size >= header_size + frame.magic.len and
        std.mem.eql(u8, bytes[header_size..][0..frame.magic.len], &frame.magic) and
        std.mem.readInt(u64, bytes[12..20], .little) == size - header_size)
        return error.UnsupportedBackupVersion;
    if (size < framed) return error.TruncatedBackup;
    const manifest = try decodeHeader(bytes[0..framed]);
    var current: []const u8 = &.{};
    var selected_bytes: []const u8 = &.{};
    var image: []const u8 = &.{};
    var payload_offset = framed;
    if (version == format_version_v3) {
        const manifest_length = std.mem.readInt(u32, bytes[84..88], .little);
        if (std.mem.readInt(u32, bytes[80..84], .little) != checkpoint.current_size or
            (manifest_length != 160 and manifest_length != 164) or
            !std.mem.allEqual(u8, bytes[192..256], 0)) return error.InvalidBackup;
        const image_length = std.math.cast(usize, std.mem.readInt(u64, bytes[88..96], .little)) orelse return error.InvalidBackup;
        payload_offset = std.math.add(usize, framed + checkpoint.current_size + manifest_length, image_length) catch return error.InvalidBackup;
        if (payload_offset > bytes.len) return error.TruncatedBackup;
        current = bytes[framed..][0..checkpoint.current_size];
        selected_bytes = bytes[framed + checkpoint.current_size ..][0..manifest_length];
        image = bytes[framed + checkpoint.current_size + manifest_length .. payload_offset];
        if (!std.mem.eql(u8, bytes[96..128], &digest(current)) or !std.mem.eql(u8, bytes[128..160], &digest(selected_bytes)) or
            !std.mem.eql(u8, bytes[160..192], &digest(image))) return error.BackupChecksumMismatch;
        try validateCheckpoint(allocator, current, selected_bytes, image, manifest.store_id, manifest.max_receipts, max_payload, maximum);
    }
    const payload = bytes[payload_offset..];
    if (manifest.journal_bytes != payload.len) return error.TruncatedBackup;
    var journal_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(payload, &journal_digest, .{});
    if (!std.mem.eql(u8, &journal_digest, &manifest.checksum)) return error.BackupChecksumMismatch;
    const metadata = journal.validateSnapshot(payload, max_payload) catch return error.InvalidBackupJournal;
    if (!std.mem.eql(u8, &metadata.store_id, &manifest.store_id) or metadata.last_sequence != manifest.last_sequence)
        return error.BackupManifestMismatch;
    if (version == format_version_v3) {
        const selected = try checkpoint.decodeManifest(selected_bytes);
        if (metadata.base_sequence == 0 or metadata.base_sequence != selected.identity.sequence or
            metadata.base_offset != selected.identity.journal_offset or metadata.last_sequence < selected.identity.sequence)
            return error.BackupManifestMismatch;
    } else if (metadata.base_sequence != 0) return error.CheckpointDependentBackupUnsupported;
    return .{ .bytes = bytes, .manifest = manifest, .current = current, .checkpoint_manifest = selected_bytes, .image = image, .journal_image = payload };
}

pub fn readValidated(allocator: Allocator, io: Io, parent: Io.Dir, name: []const u8, max_payload: usize, maximum: usize) !Artifact {
    try validateLeafName(name);
    const file = try parent.openFile(io, name, .{ .mode = .read_only, .allow_directory = false, .follow_symlinks = false });
    defer file.close(io);
    return readFile(allocator, io, file, max_payload, maximum);
}

/// Retry retains the original capture; sync uncertainty never removes it.
pub fn inspectAndSync(allocator: Allocator, io: Io, parent: Io.Dir, name: []const u8, expected_store: journal.StoreId, max_payload: usize, maximum: usize) !Manifest {
    try validateLeafName(name);
    const file = try parent.openFile(io, name, .{ .mode = .read_only, .allow_directory = false, .follow_symlinks = false });
    defer file.close(io);
    const artifact = try readFile(allocator, io, file, max_payload, maximum);
    defer allocator.free(artifact.bytes);
    if (!std.mem.eql(u8, &artifact.manifest.store_id, &expected_store)) return error.ForeignBackupStore;
    file.sync(io) catch return error.BackupPublicationUnknown;
    syncDirectory(parent, io) catch return error.BackupPublicationUnknown;
    return artifact.manifest;
}

pub fn encodeHeader(out: *[header_size]u8, manifest: Manifest) void {
    @memcpy(out[0..magic.len], magic);
    std.mem.writeInt(u32, out[8..12], format_version, .little);
    std.mem.writeInt(u64, out[12..20], manifest.journal_bytes, .little);
    @memcpy(out[20..36], &manifest.store_id);
    std.mem.writeInt(u64, out[36..44], manifest.last_sequence, .little);
    @memcpy(out[44..76], &manifest.checksum);
    std.mem.writeInt(u32, out[76..80], @intCast(manifest.max_receipts), .little);
}

pub fn decodeHeader(bytes: []const u8) !Manifest {
    if (bytes.len < magic.len + 4 or !std.mem.eql(u8, bytes[0..magic.len], magic)) return error.InvalidBackup;
    const version = std.mem.readInt(u32, bytes[8..12], .little);
    if (version != format_version and version != format_version_v3) return error.UnsupportedBackupVersion;
    if (bytes.len != (if (version == format_version_v3) header_size_v3 else header_size)) {
        if (bytes.len == header_size or bytes.len == header_size_v3) return error.UnsupportedBackupVersion;
        return error.InvalidBackup;
    }
    const max_receipts = std.mem.readInt(u32, bytes[76..80], .little);
    try store_limits.validate(max_receipts);
    return .{
        .journal_bytes = std.mem.readInt(u64, bytes[12..20], .little),
        .store_id = bytes[20..36].*,
        .last_sequence = std.mem.readInt(u64, bytes[36..44], .little),
        .checksum = bytes[44..76].*,
        .max_receipts = max_receipts,
    };
}

pub fn validateLeafName(name: []const u8) !void {
    if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.InvalidPath;
    for (name) |byte| if (byte == 0 or byte == '/' or byte == '\\') return error.InvalidPath;
}

fn syncDirectory(dir: Io.Dir, io: Io) !void {
    const descriptor = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer descriptor.close(io);
    try descriptor.sync(io);
}

test "capture preserves source identity and restore rebinds identity and rejects corrupt captures" {
    const state = @import("../engine/state.zig");
    const restore = @import("restore.zig");
    const test_options: database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", test_options);
    defer source.close();
    const status = try source.status();
    const context = status.context;
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = 0, .mutations = &.{.{ .create = .{ .key = "record", .value = "value" } }} } };
    _ = try source.transact(status.store_id, .{ .receipt_epoch = status.receipt_epoch, .context = context, .request_id = .{1} ** 16, .request_hash = state.Engine.hashCommand(command), .command = command });
    const captured = try create(std.testing.allocator, std.testing.io, &source, tmp.dir, "capture.rural", .{ .max_backup_bytes = 1024 * 1024 });
    const source_status = try source.status();
    try std.testing.expectEqual(source_status.sequence, captured.last_sequence);
    var restored = try restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "capture.rural", "restored", test_options, 1024 * 1024);
    defer restored.database.close();
    try std.testing.expectEqual(source_status.sequence, (try restored.database.status()).sequence);
    try std.testing.expectEqual(source_status.store_id, captured.store_id);
    const restored_status = try restored.database.status();
    try std.testing.expect(!std.mem.eql(u8, &captured.store_id, &restored_status.store_id));
    try std.testing.expect(!std.mem.allEqual(u8, &restored_status.store_id, 0));
    try std.testing.expectEqual(source_status.sequence + 1, restored_status.receipt_sequence_floor);
    try std.testing.expect((try restored.database.receipt(restored_status.store_id, restored_status.receipt_epoch, .{1} ** 16, restored_status.context)) == null);
    try std.testing.expectError(error.WrongStore, restored.database.receipt(captured.store_id, restored_status.receipt_epoch, .{1} ** 16, restored_status.context));
    var restored_view = try restored.database.snapshot(1, restored_status.context);
    defer restored_view.deinit();
    try std.testing.expectEqualStrings("value", restored_view.get("record").?);

    var file = try tmp.dir.openFile(std.testing.io, "capture.rural", .{ .mode = .read_write, .allow_directory = false });
    defer file.close(std.testing.io);
    try file.writePositionalAll(std.testing.io, "X", header_size);
    try file.sync(std.testing.io);
    try std.testing.expectError(error.BackupChecksumMismatch, restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "capture.rural", "corrupt", test_options, 1024 * 1024));
}

test "backup version 1 refuses instead of substituting receipt limits" {
    const restore = @import("restore.zig");
    const test_options: database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", test_options);
    defer source.close();
    const captured = try create(std.testing.allocator, std.testing.io, &source, tmp.dir, "v2.rural", .{ .max_backup_bytes = 1024 * 1024 });
    const v2 = try tmp.dir.readFileAlloc(std.testing.io, "v2.rural", std.testing.allocator, .limited(1024 * 1024));
    defer std.testing.allocator.free(v2);
    const payload = v2[header_size..];
    var v1_header: [header_size_v1]u8 = undefined;
    @memcpy(v1_header[0..magic.len], magic);
    std.mem.writeInt(u32, v1_header[8..12], format_version_v1, .little);
    std.mem.writeInt(u64, v1_header[12..20], payload.len, .little);
    @memcpy(v1_header[20..36], &captured.store_id);
    std.mem.writeInt(u64, v1_header[36..44], captured.last_sequence, .little);
    @memcpy(v1_header[44..76], &captured.checksum);
    var out = try tmp.dir.createFile(std.testing.io, "v1.rural", .{
        .read = true,
        .truncate = true,
        .exclusive = true,
        .permissions = .fromMode(0o600),
    });
    defer out.close(std.testing.io);
    try out.writePositionalAll(std.testing.io, &v1_header, 0);
    try out.writePositionalAll(std.testing.io, payload, header_size_v1);
    try out.sync(std.testing.io);

    try std.testing.expectError(error.UnsupportedBackupVersion, decodeHeader(v1_header[0..]));
    try std.testing.expectError(error.UnsupportedBackupVersion, restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "v1.rural", "restored-v1", test_options, 1024 * 1024));
    try std.testing.expectError(error.FileNotFound, tmp.dir.openDir(std.testing.io, "restored-v1", .{}));
}

test "checkpoint backups preserve actual manifest lengths and reject 161" {
    const restore = @import("restore.zig");
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const maximum = 1024 * 1024;
    const test_options: database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = maximum } };
    for ([_]usize{ 160, 164 }) |manifest_length| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var source = try database.Database.open(allocator, io, tmp.dir, "source", test_options);
        defer source.close();
        const identity: checkpoint.Identity = .{
            .store_id = source.store_id,
            .generation = 1,
            .sequence = 1,
            .journal_offset = journal.file_header_size,
            .prefix_sha256 = .{0} ** 32,
        };
        const image = try checkpoint.encodeImage(allocator, &.{
            .sequence = 1,
            .branches = &.{.{ .id = 1, .parent_id = null, .base_head = 0, .created_sequence = 0, .head = 0, .deleted = false, .records = &.{} }},
            .receipts = &.{.{ .receipt_epoch = 1, .sequence = 1, .branch_id = 0, .head = 0, .kind = .advance_versions, .request_id = .{1} ** 16, .request_hash = .{2} ** 32, .logical_request_hash = null }},
            .context = .{ .authorization_epoch = 2, .catalog_version = 2 },
            .receipt_epochs = .{ .active = 1, .floor = 1, .max_sealed = 1 },
            .receipt_sequence_floor = 1,
        }, identity, imageLimits(source.options.state.max_receipts, test_options.journal.max_payload, maximum));
        defer allocator.free(image);
        var encoded = checkpoint.encodeManifest(.{ .identity = identity, .image_length = image.len, .image_sha256 = digest(image) });
        if (manifest_length == 160) {
            std.mem.writeInt(u16, encoded[8..10], 1, .little);
            std.mem.writeInt(u16, encoded[10..12], 160, .little);
            @memcpy(encoded[128..160], &digest(encoded[0..128]));
        }
        const manifest_bytes = encoded[0..manifest_length];
        const current_bytes = checkpoint.encodeCurrent(.{ .store_id = source.store_id, .generation = 1, .manifest_sha256 = digest(manifest_bytes) });
        const dir = source.backend.wal.journal.dir;
        const manifest_name = checkpoint.generationName("manifest-", 1);
        const image_name = checkpoint.generationName("checkpoint-", 1);
        for ([_][]const u8{ "CURRENT", &manifest_name, &image_name }, [_][]const u8{ &current_bytes, manifest_bytes, image }) |name, bytes| {
            const file = try dir.createFile(io, name, .{ .permissions = .fromMode(0o600) });
            defer file.close(io);
            try file.writePositionalAll(io, bytes, 0);
            try file.sync(io);
        }
        var payload: [journal.file_header_payload_v3]u8 = @splat(0);
        @memcpy(payload[0..8], "RURALJNL");
        std.mem.writeInt(u32, payload[8..12], journal.file_version_compact, .little);
        @memcpy(payload[16..32], &source.store_id);
        std.mem.writeInt(u64, payload[32..40], identity.sequence, .little);
        std.mem.writeInt(u64, payload[40..48], identity.journal_offset, .little);
        const log = try frame.encode(allocator, .{ .kind = .catalog, .sequence = 0, .payload = &payload }, payload.len);
        defer allocator.free(log);
        try source.backend.wal.journal.file.writePositionalAll(io, log, 0);
        source.backend.wal.journal.size = log.len;
        source.backend.wal.journal.header_size = log.len;
        source.backend.wal.journal.base_sequence = identity.sequence;
        source.backend.wal.journal.base_offset = identity.journal_offset;
        source.backend.wal.journal.last_sequence = identity.sequence;
        _ = try create(allocator, io, &source, tmp.dir, "capture.rural", .{ .max_backup_bytes = maximum });
        const artifact = try readValidated(allocator, io, tmp.dir, "capture.rural", test_options.journal.max_payload, maximum);
        defer allocator.free(artifact.bytes);
        try std.testing.expectEqual(manifest_length, std.mem.readInt(u32, artifact.bytes[84..88], .little));
        try std.testing.expectEqualSlices(u8, manifest_bytes, artifact.checkpoint_manifest);
        try std.testing.expectEqualSlices(u8, image, artifact.image);
        var restored = try restore.intoNewDirectory(allocator, io, tmp.dir, "capture.rural", "restored", test_options, maximum);
        defer restored.database.close();
        try std.testing.expectEqual(identity.sequence, (try restored.database.status()).sequence);
        const file = try tmp.dir.openFile(io, "capture.rural", .{ .mode = .read_write });
        defer file.close(io);
        var invalid_length: [4]u8 = undefined;
        std.mem.writeInt(u32, &invalid_length, 161, .little);
        try file.writePositionalAll(io, &invalid_length, 84);
        try std.testing.expectError(error.InvalidBackup, readValidated(allocator, io, tmp.dir, "capture.rural", test_options.journal.max_payload, maximum));
    }
}

test "createCheckpoint rejects max_backup_bytes below header plus current size" {
    const test_options: database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", test_options);
    defer source.close();
    source.backend.wal.journal.base_sequence = 1;
    const minimum = header_size_v3 + checkpoint.current_size + 160;
    try std.testing.expectError(error.BackupLimitExceeded, create(std.testing.allocator, std.testing.io, &source, tmp.dir, "capture.rural", .{ .max_backup_bytes = minimum - 1 }));
}

test "backup of an empty store restores to an empty store" {
    const restore = @import("restore.zig");
    const test_options: database.Options = .{ .journal = .{ .max_payload = 64 * 1024, .max_log_bytes = 1024 * 1024 } };
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var source = try database.Database.open(std.testing.allocator, std.testing.io, tmp.dir, "source", test_options);
    defer source.close();
    const status = try source.status();
    const captured = try create(std.testing.allocator, std.testing.io, &source, tmp.dir, "empty.rural", .{ .max_backup_bytes = 1024 * 1024 });
    try std.testing.expectEqual(0, captured.last_sequence);
    var restored = try restore.intoNewDirectory(std.testing.allocator, std.testing.io, tmp.dir, "empty.rural", "restored", test_options, 1024 * 1024);
    defer restored.database.close();
    const restored_status = try restored.database.status();
    try std.testing.expectEqual(0, restored_status.sequence);
    try std.testing.expect(!std.mem.eql(u8, &captured.store_id, &restored_status.store_id));
    var restored_view = try restored.database.snapshot(1, status.context);
    defer restored_view.deinit();
    try std.testing.expect(restored_view.get("record") == null);
}

test "validateLeafName refuses empty, dot and dot-dot names" {
    try std.testing.expectError(error.InvalidPath, validateLeafName(""));
    try std.testing.expectError(error.InvalidPath, validateLeafName("."));
    try std.testing.expectError(error.InvalidPath, validateLeafName(".."));
}

test "validateLeafName refuses names containing NUL, slash and backslash" {
    try std.testing.expectError(error.InvalidPath, validateLeafName("a\x00b"));
    try std.testing.expectError(error.InvalidPath, validateLeafName("a/b"));
    try std.testing.expectError(error.InvalidPath, validateLeafName("/abs"));
    try std.testing.expectError(error.InvalidPath, validateLeafName("a\\b"));
}

test "validateLeafName accepts a plain name" {
    try validateLeafName("backup-1.rbk");
}
