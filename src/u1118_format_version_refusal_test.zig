//! Format                 Version constant                  Typed refusal
//! Journal                journal.file_version             RecoveryReason.unsupported_file_version
//! Rolled journal segment journal.file_version_compact     RecoveryReason.unsupported_file_version
//! WAL frame              frame.format_version             error.UnsupportedVersion
//! Checkpoint image       checkpoint.image_version         error.UnsupportedCheckpoint
//! Checkpoint manifest    checkpoint.manifest_version      error.UnsupportedManifest
//! Checkpoint CURRENT     checkpoint.current_version       error.UnsupportedCurrent
//! Backup                 backup.format_version            error.UnsupportedBackupVersion
//! Event manifest         event_manifest.format_version    error.UnsupportedVersion
//! NM2 catalog summary    nm2.summary_version              error.UnsupportedCatalogVersion
//! NM2 catalog branch     nm2.branch_version (ASCII)       error.UnsupportedCatalogVersion
//! Grove commit envelope  grove.version                    error.UnsupportedVersion
//!
//! These fixtures pin complete byte layouts, including checksums, independently
//! of the encoders. Adjacent supported versions still require their own layouts.
const std = @import("std");
const backup = @import("storage/backup.zig");
const checkpoint = @import("storage/checkpoint.zig");
const checkpoint_image = @import("engine/checkpoint_image.zig");
const event_manifest = @import("storage/event_manifest.zig");
const frame = @import("storage/frame.zig");
const grove = @import("storage/grove_format.zig");
const journal = @import("storage/journal.zig");
const journal_segments = @import("storage/journal_segments.zig");
const nm2 = @import("storage/nm2_catalog_codec.zig");

const t = std.testing;
const a = t.allocator;
const io = t.io;
const Sha256 = std.crypto.hash.sha2.Sha256;
const store_id = [16]u8{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
const patterned_word: u64 = 0x0102030405060708;

const journal_hex =
    "525552414c57414c010003000000000000000000000000002000000000000000" ++
    "81628c3e4d7b19a8083a8b58a345fc759b8c05f376800af5d3f429cb3026a8e1" ++
    "525552414c4a4e4c04000000000000000102030405060708090a0b0c0d0e0f10";

const journal_segment_hex =
    "525552414c57414c010003000000000000000000000000003000000000000000" ++
    "55a204ce19a93c361f3828b380f29e4c94e98f87e39f0c066af76ef6759eae79" ++
    "525552414c4a4e4c05000000000000000102030405060708090a0b0c0d0e0f10" ++
    "08070605040302010907060504030201";

const frame_hex =
    "525552414c57414c010001000000000008070605040302010500000000000000" ++
    "ac68a7ceb81dec1e9c49e4dd5bf4314173e1681f9eaba34cf848ecbf77fe4290" ++
    "68656c6c6f";

const checkpoint_image_hex =
    "525552414c43503203008c00000000000102030405060708090a0b0c0d0e0f10" ++
    "0807060504030201000000000000000009070605040302010000000000000000" ++
    "a100000000000000222222222222222222222222222222222222222222222222" ++
    "22222222222222222e8d4ee31b18dbd664a0a58e3c329269f386c2c5650d1063" ++
    "93a8d2617b617a42040302010100000000000000010000000000000001000000" ++
    "0000000001000000000000000100000000000000010000000000000000000000" ++
    "0000000000000000000000000000000000000000000000000000000000000000" ++
    "0000000000000000000000000000000000000000000000000000000000000000" ++
    "0000000000000000000000000000000000000000000000000000000000000000" ++
    "00000000000000000000000000";

const checkpoint_manifest_hex =
    "525552414c4d46310200a400000000000102030405060708090a0b0c0d0e0f10" ++
    "0807060504030201000000000000000009070605040302012d01000000000000" ++
    "ad1728013ce40e054c63269e48b7e2deb01bd07652ac80450d9897082c498c59" ++
    "2222222222222222222222222222222222222222222222222222222222222222" ++
    "827dbbda0b5ed06d99167d6bd950e00228aa2d92b93a4c75d0e979d2725f1fc3" ++
    "04030201";

const checkpoint_current_hex =
    "525552414c43553101006800000000000102030405060708090a0b0c0d0e0f10" ++
    "0807060504030201bc40441303d0b9d990d15552dd120cb67ea997fcf18ea31e" ++
    "0a130e9ada5101540667ebca94d9ba6b57b9ca28f65aecfc8deed1da63ede695" ++
    "880c57e31979917d";

const backup_header_hex =
    "525552414c424b310200000060000000000000000102030405060708090a0b0c" ++
    "0d0e0f100000000000000000d427da91757848103775e1781c525edb04f2723c" ++
    "71c1c7bb5bf0653dddccd64845230100";

const event_manifest_hex =
    "525552414c4d414e01003000000000000102030405060708090a0b0c0d0e0f10" ++
    "08070605040302010000000000000000";

const nm2_summary_hex =
    "525552414c4e4d32020000000000000001000000000000000100000000000000" ++
    "0807060504030201000000000000000001000000000000000000000000000000" ++
    "0000000000000000000000000000000000000000000000000000000000000000" ++
    "0000000000000000000000000000000000000000000000000000000000000000" ++
    "0000000000000000000000000000000000000000000000000000000000000000" ++
    "0000000000000000000000000000000000000000000000000000000000000000" ++
    "0000000000000000000000000000000000000000000000000000000000000000" ++
    "5d28263ba67759654904992d9de3a030df982505d4063662e840b7525098b987";

const nm2_branch_hex =
    "525552414c425232080706050403020101000000000000000200000000000000" ++
    "0300000000000000040000000000000001000000000000000000000000000000";

const grove_commit_hex =
    "524752563030303202000200a80000000102030405060708090a0b0c0d0e0f10" ++
    "01016e0807060504030201000000000000000012200000000000000000000000" ++
    "0000000000000000000000000000000000000000000100000000000000000000" ++
    "0000000000000000000000000000000000000000000000000000000000000000" ++
    "0000000000000000001220000000000000000000000000000000000000000000" ++
    "000000000000000000000001000000000000000000000000f91b42372f7794d4" ++
    "e25041781bfe913c79eac52c26a5301daea5c7492f63206b";

fn fromHex(comptime literal: []const u8) [literal.len / 2]u8 {
    @setEvalBranchQuota(10_000);
    var bytes: [literal.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&bytes, literal) catch unreachable;
    return bytes;
}

fn wrongVersions(comptime T: type, current: T) [4]T {
    // The all-ones 32-bit input fills exactly the version field, leaving its
    // neighboring fields untouched even when the wire version is narrower.
    return .{ 0, current - 1, current + 1, @truncate(@as(u32, 0xffff_ffff)) };
}

fn expectVersion(comptime T: type, bytes: []const u8, offset: usize, version: T) !void {
    try t.expectEqual(version, std.mem.readInt(T, bytes[offset..][0..@sizeOf(T)], .little));
}

fn hash(bytes: []const u8) [32]u8 {
    var digest: [32]u8 = undefined;
    Sha256.hash(bytes, &digest, .{});
    return digest;
}

fn writeFile(dir: std.Io.Dir, name: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, name, .{ .permissions = .fromMode(0o600) });
    defer file.close(io);
    try file.writePositionalAll(io, bytes, 0);
}

fn reportSeed() void {
    std.debug.print("format-version-refusal seed=0x{x}\n", .{t.random_seed});
}

const journal_options: journal.Options = .{
    .max_payload = 1024,
    .max_log_bytes = 4096,
    .segment_bytes = journal.file_header_size + frame.header_size,
    .torn_tail = .repair_unacknowledged,
};

fn checkJournalVersion(segment: u32, version: u32, golden: []const u8, base_sequence: u64, base_offset: u64) !void {
    const metadata = try journal.validateSnapshot(golden, journal_options.max_payload);
    try t.expectEqualDeep(journal.Metadata{
        .store_id = store_id,
        .last_sequence = base_sequence,
        .base_sequence = base_sequence,
        .base_offset = base_offset,
    }, metadata);

    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var original: [journal.file_header_size_v3 + frame.header_size]u8 = undefined;
    const len = blk: {
        var owner = try journal.Journal.open(a, io, tmp.dir, "db", journal_options);
        defer owner.close();
        if (segment == 2) {
            try t.expectEqual(@as(u64, 1), try owner.append(.transaction, ""));
            try t.expectEqual(@as(u64, 2), try owner.append(.transaction, ""));
        }
        try t.expectEqual(segment, owner.segment);
        try t.expectEqual(@as(u64, segment - 1), owner.base_sequence);
        break :blk try owner.file.readPositionalAll(io, &original, 0);
    };
    const header = try frame.decode(original[0..len], journal_options.max_payload);
    try expectVersion(u32, original[0..len], frame.header_size + 8, version);
    try t.expectEqual(golden.len, header.consumed);
    // The store ID and rolling offsets come from the live journal. The other
    // payload bytes must match the independent fixture.
    try t.expectEqualSlices(u8, golden[frame.header_size..][0..16], header.frame.payload[0..16]);

    const dir = try tmp.dir.openDir(io, "db", .{});
    defer dir.close(io);
    var name_buf: [18]u8 = undefined;
    const path = try journal_segments.fileName(&name_buf, segment);
    var options = journal_options;
    options.create_if_missing = false;
    {
        var reopened = try journal.Journal.open(a, io, tmp.dir, "db", options);
        defer reopened.close();
        try t.expectEqual(.clean, std.meta.activeTag(reopened.recovery));
        try t.expectEqual(@as(u64, if (segment == 2) 2 else 0), reopened.last_sequence);
        try t.expectEqual(@as(u64, if (segment == 2) journal.file_header_size + frame.header_size else 0), reopened.base_offset);
    }
    for (wrongVersions(u32, version)) |wrong| {
        var payload: [journal.file_header_payload_v3]u8 = undefined;
        const mutated_payload = payload[0..header.frame.payload.len];
        @memcpy(mutated_payload, header.frame.payload);
        std.mem.writeInt(u32, mutated_payload[8..12], wrong, .little);
        const encoded = try frame.encode(a, .{ .kind = .catalog, .sequence = 0, .payload = mutated_payload }, journal_options.max_payload);
        defer a.free(encoded);
        var artifact = original;
        @memcpy(artifact[0..encoded.len], encoded);
        try writeFile(dir, path, artifact[0..len]);

        var reopened = try journal.Journal.open(a, io, tmp.dir, "db", options);
        defer reopened.close();
        try t.expectEqual(.required, std.meta.activeTag(reopened.recovery));
        const issue = reopened.recovery.required;
        try t.expectEqual(.unsupported_file_version, issue.reason);
        try t.expectEqual(@as(u64, 0), issue.valid_bytes);
        try t.expectEqual(@as(u64, 0), reopened.last_sequence);
        try t.expectEqual(@as(?journal.StoreId, null), reopened.store_id);
        try t.expectError(error.RecoveryRequired, reopened.replay());
        try t.expectError(error.RecoveryRequired, reopened.append(.transaction, ""));
        try t.expectEqual(@as(u64, len), (try reopened.file.stat(io)).size);
        var after: @TypeOf(original) = undefined;
        try t.expectEqual(len, try reopened.file.readPositionalAll(io, &after, 0));
        try t.expectEqualSlices(u8, artifact[0..len], after[0..len]);
    }
}

test "journal header version and little-endian framing" {
    errdefer reportSeed();
    try checkJournalVersion(1, journal.file_version, &fromHex(journal_hex), 0, 0);
}

test "rolled journal segment version and little-endian base boundary" {
    errdefer reportSeed();
    try checkJournalVersion(2, journal.file_version_compact, &fromHex(journal_segment_hex), patterned_word, patterned_word + 1);
}

test "WAL frame version and little-endian sequence and length" {
    errdefer reportSeed();
    const golden = fromHex(frame_hex);
    const expected: frame.Frame = .{ .kind = .transaction, .sequence = patterned_word, .payload = "hello" };
    const encoded = try frame.encode(a, expected, 5);
    defer a.free(encoded);
    try expectVersion(u16, encoded, 8, frame.format_version);
    try t.expectEqualSlices(u8, &golden, encoded);
    const decoded = try frame.decode(&golden, 5);
    try t.expectEqualDeep(expected, decoded.frame);
    try t.expectEqual(golden.len, decoded.consumed);
    for (wrongVersions(u16, frame.format_version)) |wrong| {
        std.mem.writeInt(u16, encoded[8..10], wrong, .little);
        var checksum = frame.PayloadChecksum.start(encoded[0..32]);
        checksum.update(encoded[64..]);
        @memcpy(encoded[32..64], &checksum.finish());
        try t.expectError(error.UnsupportedVersion, frame.decode(encoded, 5));
    }
}

const checkpoint_limits: checkpoint.Limits = .{
    .max_branches = 1,
    .max_receipts = 1,
    .max_records_per_branch = 1,
    .max_key_bytes = 64,
    .max_value_bytes = 64,
    .max_suffix_bytes = 4096,
    .max_frame_payload = 1024,
};
const checkpoint_identity: checkpoint.Identity = .{
    .segment = 0x01020304,
    .store_id = store_id,
    .generation = patterned_word,
    .sequence = 0,
    .journal_offset = patterned_word + 1,
    .prefix_sha256 = @splat(0x22),
};

test "checkpoint image version and little-endian identity and body" {
    errdefer reportSeed();
    const golden = fromHex(checkpoint_image_hex);
    const image: checkpoint_image.Image = .{
        .sequence = 0,
        .branches = &.{},
        .receipts = &.{},
        .context = .{ .authorization_epoch = 1, .catalog_version = 1 },
        .receipt_epochs = .{ .active = 1, .floor = 1, .max_sealed = 1 },
        .receipt_sequence_floor = 1,
    };
    const encoded = try checkpoint.encodeImage(a, &image, checkpoint_identity, checkpoint_limits);
    defer a.free(encoded);
    try expectVersion(u16, encoded, 8, checkpoint.image_version);
    try t.expectEqualSlices(u8, &golden, encoded);
    var decoded = try checkpoint.decodeImage(a, &golden, checkpoint_limits);
    defer decoded.deinit();
    try t.expectEqualDeep(checkpoint_identity, decoded.identity);
    try t.expectEqualDeep(image, decoded.owned.image);

    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(io, "image", .{ .read = true, .permissions = .fromMode(0o600) });
    defer file.close(io);
    for (wrongVersions(u16, checkpoint.image_version)) |wrong| {
        std.mem.writeInt(u16, encoded[8..10], wrong, .little);
        @memset(encoded[104..136], 0);
        @memcpy(encoded[104..136], &hash(encoded));
        try t.expectError(error.UnsupportedCheckpoint, checkpoint.decodeImage(a, encoded, checkpoint_limits));
        try file.writePositionalAll(io, encoded, 0);
        const manifest: checkpoint.Manifest = .{
            .identity = checkpoint_identity,
            .image_length = encoded.len,
            .image_sha256 = hash(encoded),
        };
        try t.expectError(error.UnsupportedCheckpoint, checkpoint.decodeImageFile(a, io, file, manifest, checkpoint_limits));
    }
}

test "checkpoint manifest version and little-endian identity and image length" {
    errdefer reportSeed();
    const golden = fromHex(checkpoint_manifest_hex);
    const image = fromHex(checkpoint_image_hex);
    const expected: checkpoint.Manifest = .{
        .identity = checkpoint_identity,
        .image_length = image.len,
        .image_sha256 = hash(&image),
    };
    var encoded = checkpoint.encodeManifest(expected);
    try expectVersion(u16, &encoded, 8, checkpoint.manifest_version);
    try t.expectEqualSlices(u8, &golden, &encoded);
    try t.expectEqualDeep(expected, try checkpoint.decodeManifest(&golden));
    for (wrongVersions(u16, checkpoint.manifest_version)) |wrong| {
        std.mem.writeInt(u16, encoded[8..10], wrong, .little);
        var checksum = Sha256.init(.{});
        checksum.update(encoded[0..128]);
        checksum.update(encoded[160..]);
        @memcpy(encoded[128..160], &checksum.finalResult());
        try t.expectError(error.UnsupportedManifest, checkpoint.decodeManifest(&encoded));
    }
}

test "checkpoint CURRENT version and little-endian generation" {
    errdefer reportSeed();
    const golden = fromHex(checkpoint_current_hex);
    const manifest = fromHex(checkpoint_manifest_hex);
    const expected: checkpoint.Current = .{
        .store_id = store_id,
        .generation = patterned_word,
        .manifest_sha256 = hash(&manifest),
    };
    var encoded = checkpoint.encodeCurrent(expected);
    try expectVersion(u16, &encoded, 8, checkpoint.current_version);
    try t.expectEqualSlices(u8, &golden, &encoded);
    try t.expectEqualDeep(expected, try checkpoint.decodeCurrent(&golden));
    for (wrongVersions(u16, checkpoint.current_version)) |wrong| {
        std.mem.writeInt(u16, encoded[8..10], wrong, .little);
        @memcpy(encoded[72..], &hash(encoded[0..72]));
        try t.expectError(error.UnsupportedCurrent, checkpoint.decodeCurrent(&encoded));
    }
}

test "backup version and little-endian lengths and receipt limit" {
    errdefer reportSeed();
    const golden = fromHex(backup_header_hex ++ journal_hex);
    const journal_bytes = fromHex(journal_hex);
    const expected: backup.Manifest = .{
        .store_id = store_id,
        .journal_bytes = journal_bytes.len,
        .last_sequence = 0,
        .checksum = hash(&journal_bytes),
        .max_receipts = 0x12345,
    };
    var encoded: [golden.len]u8 = undefined;
    backup.encodeHeader(encoded[0..backup.header_size], expected);
    @memcpy(encoded[backup.header_size..], &journal_bytes);
    try expectVersion(u32, &encoded, 8, backup.format_version);
    try t.expectEqualSlices(u8, &golden, &encoded);

    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try writeFile(tmp.dir, "capture", &golden);
    const artifact = try backup.readValidated(a, io, tmp.dir, "capture", 1024, 4096);
    defer a.free(artifact.bytes);
    try t.expectEqualDeep(expected, artifact.manifest);
    try t.expectEqualSlices(u8, &journal_bytes, artifact.journal_image);
    for (wrongVersions(u32, backup.format_version)) |wrong| {
        std.mem.writeInt(u32, encoded[8..12], wrong, .little);
        try t.expectError(error.UnsupportedBackupVersion, backup.decodeHeader(encoded[0..backup.header_size]));
        try writeFile(tmp.dir, "capture", &encoded);
        try t.expectError(error.UnsupportedBackupVersion, backup.readValidated(a, io, tmp.dir, "capture", 1024, 4096));
    }
}

// The inactive event manifest exposes a header decoder and no production writer.
fn encodeEventHeader(header: event_manifest.Header) [event_manifest.header_size]u8 {
    var bytes: [event_manifest.header_size]u8 = @splat(0);
    @memcpy(bytes[0..8], &event_manifest.magic);
    std.mem.writeInt(u16, bytes[8..10], event_manifest.format_version, .little);
    std.mem.writeInt(u16, bytes[10..12], event_manifest.header_length, .little);
    @memcpy(bytes[16..32], &header.store_id);
    std.mem.writeInt(u64, bytes[32..40], header.generation, .little);
    std.mem.writeInt(u32, bytes[40..44], header.segment_entry_count, .little);
    return bytes;
}

test "event manifest version and little-endian generation" {
    errdefer reportSeed();
    const golden = fromHex(event_manifest_hex);
    const expected: event_manifest.Header = .{ .store_id = store_id, .generation = patterned_word, .segment_entry_count = 0 };
    var encoded = encodeEventHeader(expected);
    try expectVersion(u16, &encoded, 8, event_manifest.format_version);
    try t.expectEqualSlices(u8, &golden, &encoded);
    try t.expectEqualDeep(expected, try event_manifest.decodeHeader(&golden));
    for (wrongVersions(u16, event_manifest.format_version)) |wrong| {
        std.mem.writeInt(u16, encoded[8..10], wrong, .little);
        try t.expectError(error.UnsupportedVersion, event_manifest.decodeHeader(&encoded));
    }
}

test "NM2 catalog summary version and little-endian record count" {
    errdefer reportSeed();
    const golden = fromHex(nm2_summary_hex);
    const expected: nm2.Summary = .{ .data_records = patterned_word };
    const root: nm2.RootId = .{
        .store_id = store_id,
        .incarnation = @splat(1),
        .generation = 1,
        .digest = @splat(2),
        .branch_id = 1,
        .head = 0,
        .sequence = 0,
        .receipt_epoch = 1,
        .receipt_floor = 1,
    };
    var encoded = try nm2.encodeSummary(expected);
    try expectVersion(u32, &encoded, 8, nm2.summary_version);
    try t.expectEqualSlices(u8, &golden, &encoded);
    try t.expectEqualDeep(expected, try nm2.decodeSummary(&golden, root, 0, 1));
    for (wrongVersions(u32, nm2.summary_version)) |wrong| {
        std.mem.writeInt(u32, encoded[8..12], wrong, .little);
        @memcpy(encoded[224..], &hash(encoded[0..224]));
        try t.expectError(error.UnsupportedCatalogVersion, nm2.decodeSummary(&encoded, root, 0, 1));
    }
}

test "NM2 catalog branch version and mixed-endian key and row" {
    errdefer reportSeed();
    const golden = fromHex(nm2_branch_hex);
    const key = fromHex("060102030405060708");
    const expected: nm2.BranchRow = .{ .id = patterned_word, .parent = 1, .base_head = 2, .created = 3, .head = 4, .records = 1 };
    var encoded = try nm2.encodeBranch(expected);
    try expectVersion(u8, &encoded, 7, nm2.branch_version);
    try t.expectEqualSlices(u8, &golden, &encoded);
    try t.expectEqualSlices(u8, &key, &nm2.branchKey(expected.id));
    try t.expectEqualDeep(expected, try nm2.decodeBranch(&key, &golden));
    for (wrongVersions(u8, nm2.branch_version) ++ [_]u8{'0'}) |wrong| {
        encoded[7] = wrong;
        try t.expectError(error.UnsupportedCatalogVersion, nm2.decodeBranch(&key, &encoded));
    }
}

test "Grove envelope version and little-endian commit generation and boundaries" {
    errdefer reportSeed();
    const golden = fromHex(grove_commit_hex);
    const expected: grove.Commit = .{ .store_id = store_id, .node = "n", .generation = patterned_word, .head = .{}, .index = .{} };
    const encoded = try grove.encodeCommit(a, expected);
    defer a.free(encoded);
    try expectVersion(u16, encoded, 8, grove.version);
    try t.expectEqualSlices(u8, &golden, encoded);
    const decoded = try grove.decodeCommit(a, &golden);
    defer decoded.deinit(a);
    try t.expectEqualDeep(expected, decoded);
    for (wrongVersions(u16, grove.version)) |wrong| {
        std.mem.writeInt(u16, encoded[8..10], wrong, .little);
        const digest_offset = encoded.len - 32;
        @memcpy(encoded[digest_offset..], &hash(encoded[0..digest_offset]));
        try t.expectError(error.UnsupportedVersion, grove.decodeCommit(a, encoded));
    }
}
