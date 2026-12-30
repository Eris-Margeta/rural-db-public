//! Offline journal compaction into a new store directory (ADR-004 D4).
//! Source bytes are never modified or deleted. The target receives CURRENT,
//! the latest checkpoint generation files, the required `table.limits`, and a
//! compacted journal whose frames start after the checkpoint offset. The target
//! name appears only after the complete staging directory is synced and checked.

const std = @import("std");
const checkpoint = @import("checkpoint.zig");
const codec = @import("frame.zig");
const journal = @import("journal.zig");
const store_limits = @import("store_limits.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const Result = struct {
    source_journal_bytes: u64,
    compacted_journal_bytes: u64,
    base_sequence: u64,
    base_offset: u64,
    store_id: journal.StoreId,
};

pub const Options = struct {
    max_payload: usize,
    max_log_bytes: usize,
    max_image_bytes: usize = checkpoint.max_image_bytes,
};

/// Takes the source `owner.lock`, copies the latest checkpoint into an exclusive
/// target directory, and writes a compacted journal. Hashes the source journal
/// before and after to prove it was unchanged.
pub fn intoNewDirectory(
    allocator: Allocator,
    io: Io,
    source_parent: Io.Dir,
    source_name: []const u8,
    target_parent: Io.Dir,
    target_name: []const u8,
    options: Options,
) !Result {
    try validateName(source_name);
    try validateName(target_name);

    var source = try journal.Journal.open(allocator, io, source_parent, source_name, .{
        .max_payload = options.max_payload,
        .max_log_bytes = options.max_log_bytes,
        .create_if_missing = false,
    });
    defer source.close();
    if (source.recovery != .clean) return error.RecoveryRequired;
    if (source.segment != 1 or source.first_segment != 1) return error.UnsupportedSegmentedCompaction;
    if (source.base_sequence != 0) return error.AlreadyCompacted;

    const store_id = try source.storeId();
    const max_receipts = (try store_limits.read(io, source.dir)) orelse return error.MissingStoreLimits;
    const limits: checkpoint.Limits = .{
        .max_image_bytes = options.max_image_bytes,
        .max_branches = options.max_image_bytes / 45,
        .max_receipts = max_receipts,
        // Receipt capacity does not bound the number of records in a batch.
        // These are the minimum serialized sizes; owned/total budgets still apply.
        .max_records_per_branch = options.max_image_bytes / 8,
        // Persisted images can contain any key/value admitted by their owner.
        // The image byte budget, rather than unrelated defaults, bounds these.
        .max_key_bytes = options.max_image_bytes,
        .max_value_bytes = options.max_image_bytes,
        .max_suffix_bytes = options.max_log_bytes,
        .max_frame_payload = options.max_payload,
    };
    var loaded = try checkpoint.load(allocator, io, source.dir, store_id, limits);
    defer loaded.deinit();
    const identity = loaded.manifest.identity;
    if (identity.journal_offset > source.size or identity.sequence > source.lastSequence())
        return error.RecoveryRequired;
    if (identity.segment != 1 or identity.journal_offset < journal.file_header_size) return error.InvalidIdentity;
    if (!std.mem.eql(u8, &identity.prefix_sha256, &try checkpoint.hashFilePrefix(io, source.file, identity.journal_offset))) return error.CheckpointPrefixMismatch;

    const before = try hashFile(io, source.file, source.size);

    // A crash may leave an unselected staging directory, never a partial target.
    // Journal.open rejects the staging prefix. Fresh names allow safe retries.
    var staging_buffer: [64]u8 = undefined;
    const staging_name = try createStaging(io, target_parent, &staging_buffer);
    var published = false;
    errdefer if (!published) target_parent.deleteTree(io, staging_name) catch {};
    const target_dir = try target_parent.openDir(io, staging_name, .{ .follow_symlinks = false });
    defer target_dir.close(io);

    const target_lock = try target_dir.createFile(io, journal.lock_name, .{
        .read = true,
        .truncate = false,
        .exclusive = true,
        .lock = .exclusive,
        .lock_nonblocking = true,
        .permissions = .fromMode(0o600),
    });
    defer target_lock.close(io);
    try target_lock.sync(io);

    const image_name = checkpoint.generationName("checkpoint-", identity.generation);
    const manifest_name = checkpoint.generationName("manifest-", identity.generation);
    try copyNamed(allocator, io, source.dir, target_dir, &image_name);
    try copyNamed(allocator, io, source.dir, target_dir, &manifest_name);
    try copyNamed(allocator, io, source.dir, target_dir, "CURRENT");
    // The required cap was admitted before any target creation.
    try copyNamed(allocator, io, source.dir, target_dir, store_limits.file_name);

    var header_payload: [journal.file_header_payload_v3]u8 = undefined;
    @memcpy(header_payload[0..8], "RURALJNL");
    std.mem.writeInt(u32, header_payload[8..12], journal.file_version_compact, .little);
    @memset(header_payload[12..16], 0);
    @memcpy(header_payload[16..32], &store_id);
    std.mem.writeInt(u64, header_payload[32..40], identity.sequence, .little);
    std.mem.writeInt(u64, header_payload[40..48], identity.journal_offset, .little);
    const header = if (identity.sequence == 0) blk: {
        // A zero-base compact header is invalid. Nothing precedes an empty
        // checkpoint, so retain the ordinary header and the entire suffix.
        const bytes = try allocator.alloc(u8, journal.file_header_size);
        errdefer allocator.free(bytes);
        if (try source.file.readPositionalAll(io, bytes, 0) != bytes.len) return error.FileChangedDuringRead;
        break :blk bytes;
    } else try codec.encode(allocator, .{
        .kind = .catalog,
        .sequence = 0,
        .payload = &header_payload,
    }, header_payload.len);
    defer allocator.free(header);

    const suffix_len = source.size - identity.journal_offset;
    const compacted_size = header.len + suffix_len;
    if (compacted_size > options.max_log_bytes) return error.LogLimitExceeded;

    var out = try target_dir.createFile(io, journal.file_name, .{
        .read = true,
        .truncate = false,
        .exclusive = true,
        .permissions = .fromMode(0o600),
    });
    defer out.close(io);
    try out.writePositionalAll(io, header, 0);
    try copyRange(io, source.file, identity.journal_offset, out, header.len, suffix_len);
    try out.sync(io);
    try syncDirectory(target_dir, io);

    const after = try hashFile(io, source.file, source.size);
    if (!std.mem.eql(u8, &before, &after)) return error.SourceChangedDuringCompact;

    const image = try readExact(allocator, io, out, compacted_size);
    defer allocator.free(image);
    const meta = try journal.validateSnapshot(image, options.max_payload);
    if (!std.mem.eql(u8, &meta.store_id, &store_id) or meta.base_sequence != identity.sequence or
        meta.base_offset != (if (identity.sequence == 0) @as(u64, 0) else identity.journal_offset) or meta.last_sequence != source.lastSequence())
        return error.CompactValidationFailed;

    // renamePreserve protects an existing destination, including an empty one.
    try Io.Dir.renamePreserve(target_parent, staging_name, target_parent, target_name, io);
    published = true;
    syncDirectory(target_parent, io) catch return error.CompactPublicationUnknown;

    return .{
        .source_journal_bytes = source.size,
        .compacted_journal_bytes = compacted_size,
        .base_sequence = identity.sequence,
        .base_offset = identity.journal_offset,
        .store_id = store_id,
    };
}

fn createStaging(io: Io, parent: Io.Dir, buffer: *[64]u8) ![]const u8 {
    for (0..16) |_| {
        var random: [16]u8 = undefined;
        try io.randomSecure(&random);
        const name = try std.fmt.bufPrint(buffer, journal.staging_prefix ++ "compact-{s}", .{std.fmt.bytesToHex(random, .lower)});
        parent.createDir(io, name, .fromMode(0o700)) catch |err| switch (err) {
            error.PathAlreadyExists => continue,
            else => return err,
        };
        return name;
    }
    return error.StagingNamesExhausted;
}

fn validateName(name: []const u8) !void {
    if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.InvalidName;
    if (std.mem.indexOfScalar(u8, name, '/') != null or std.mem.indexOfScalar(u8, name, 0) != null)
        return error.InvalidName;
    if (std.mem.startsWith(u8, name, journal.staging_prefix)) return error.InvalidName;
}

fn copyNamed(allocator: Allocator, io: Io, source: Io.Dir, target: Io.Dir, name: []const u8) !void {
    const bytes = try source.readFileAlloc(io, name, allocator, .limited(64 * 1024 * 1024 + 1));
    defer allocator.free(bytes);
    const file = try target.createFile(io, name, .{
        .read = true,
        .truncate = false,
        .exclusive = true,
        .permissions = .fromMode(0o600),
    });
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
    try file.sync(io);
}

fn copyRange(io: Io, source: Io.File, source_offset: u64, dest: Io.File, dest_offset: u64, length: u64) !void {
    var buffer: [journal.capture_chunk_bytes]u8 = undefined;
    var at: u64 = 0;
    while (at < length) {
        const want: usize = @intCast(@min(buffer.len, length - at));
        if (try source.readPositionalAll(io, buffer[0..want], source_offset + at) != want)
            return error.FileChangedDuringRead;
        try dest.writePositionalAll(io, buffer[0..want], dest_offset + at);
        at += want;
    }
}

fn hashFile(io: Io, file: Io.File, length: u64) ![32]u8 {
    var hasher = Sha256.init(.{});
    var buffer: [64 * 1024]u8 = undefined;
    var at: u64 = 0;
    while (at < length) {
        const want: usize = @intCast(@min(buffer.len, length - at));
        if (try file.readPositionalAll(io, buffer[0..want], at) != want) return error.FileChangedDuringRead;
        hasher.update(buffer[0..want]);
        at += want;
    }
    return hasher.finalResult();
}

fn readExact(allocator: Allocator, io: Io, file: Io.File, maximum: u64) ![]u8 {
    const stat = try file.stat(io);
    if (stat.size != maximum) return error.FileChangedDuringRead;
    const bytes = try allocator.alloc(u8, @intCast(maximum));
    errdefer allocator.free(bytes);
    if (try file.readPositionalAll(io, bytes, 0) != bytes.len) return error.FileChangedDuringRead;
    return bytes;
}

fn syncDirectory(dir: Io.Dir, io: Io) !void {
    const descriptor = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer descriptor.close(io);
    try descriptor.sync(io);
}
