const std = @import("std");
const rural = @import("rural");
const checkpoint = rural.checkpoint;
const dto = rural.checkpoint_image;
const frame = rural.log_frame;
const a = std.testing.allocator;
const limits: checkpoint.Limits = .{ .max_branches = 8, .max_receipts = 8, .max_records_per_branch = 8, .max_key_bytes = 128, .max_value_bytes = 128, .max_suffix_bytes = 4096, .max_frame_payload = 512 };
const identity: checkpoint.Identity = .{ .store_id = .{0x12} ** 16, .generation = 7, .sequence = 1, .journal_offset = 96, .prefix_sha256 = .{0x34} ** 32 };
const entries = [_]dto.Entry{.{ .key = "alpha", .value = "one" }};
const branches = [_]dto.Branch{ .{ .id = 1, .parent_id = null, .base_head = 0, .created_sequence = 0, .head = 1, .deleted = false, .records = &entries }, .{ .id = 2, .parent_id = 1, .base_head = 1, .created_sequence = 1, .head = 1, .deleted = true, .records = &.{} } };
const receipts = [_]dto.Receipt{.{ .receipt_epoch = 1, .sequence = 1, .branch_id = 1, .head = 1, .kind = .batch, .request_id = .{0x56} ** 16, .request_hash = .{0x78} ** 32, .logical_request_hash = null }};
// Structural codec fixture: deliberately independent of Engine timeline rules.
// The capture/replay composition test exercises semantically importable state.
const image: dto.Image = .{ .sequence = 1, .context = .{ .authorization_epoch = 4, .catalog_version = 9 }, .branches = &branches, .receipts = &receipts };

test "PF09 structural DTO round trip, bytes and every truncation" {
    const bytes = try checkpoint.encodeImage(a, &image, identity, limits);
    defer a.free(bytes);
    try std.testing.expectEqual(@as(usize, 140 + 161 + 45 * 2 + 8 + 5 + 3 + 114), bytes.len);
    try std.testing.expectEqualStrings("RURALCP2", bytes[0..8]);
    try std.testing.expectEqual(@as(u16, 3), std.mem.readInt(u16, bytes[8..10], .little));
    try std.testing.expectEqual(@as(u64, 7), std.mem.readInt(u64, bytes[32..40], .little));
    try std.testing.expectEqual(@as(u64, 1), std.mem.readInt(u64, bytes[40..48], .little));
    // Independently assembled from the format fields with Python hashlib.
    var fixture_sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &fixture_sha, .{});
    try std.testing.expectEqualStrings("b1c69987e328cb882ae0ad01f7dfa92a4e22a1e0e48a4d04da9c6ce705980e73", &std.fmt.bytesToHex(fixture_sha, .lower));
    for (0..bytes.len) |end| {
        if (checkpoint.decodeImage(a, bytes[0..end], limits)) |result| {
            var owned = result;
            owned.deinit();
            return error.TruncationAccepted;
        } else |_| {}
    }
    var decoded = try checkpoint.decodeImage(a, bytes, limits);
    defer decoded.deinit();
    try std.testing.expectEqual(@as(u64, 4), decoded.owned.image.context.authorization_epoch);
    try std.testing.expect(decoded.owned.image.branches[1].deleted);
    try std.testing.expectEqualStrings("one", decoded.owned.image.branches[0].records[0].value);
    try std.testing.expectEqualDeep(receipts[0], decoded.owned.image.receipts[0]);
}

test "PF09 manifest CURRENT and suffix integrity" {
    const bytes = try checkpoint.encodeImage(a, &image, identity, limits);
    defer a.free(bytes);
    var image_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &image_digest, .{});
    const manifest = checkpoint.encodeManifest(.{ .identity = identity, .image_length = bytes.len, .image_sha256 = image_digest });
    try std.testing.expectEqualStrings("RURALMF1", manifest[0..8]);
    const parsed = try checkpoint.decodeManifest(&manifest);
    try std.testing.expectEqual(@as(u64, bytes.len), parsed.image_length);
    var manifest_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&manifest, &manifest_digest, .{});
    const current = checkpoint.encodeCurrent(.{ .store_id = identity.store_id, .generation = 7, .manifest_sha256 = manifest_digest });
    try std.testing.expectEqual(@as(u64, 7), (try checkpoint.decodeCurrent(&current)).generation);
    const next = try frame.encode(a, .{ .kind = .transaction, .sequence = 2, .payload = "intent" }, limits.max_frame_payload);
    defer a.free(next);
    var suffix = try checkpoint.inspectSuffix(a, next, 1, limits);
    defer suffix.deinit(a);
    try std.testing.expectEqual(checkpoint.SuffixStatus.clean, suffix.status);
    try std.testing.expectEqual(@as(u64, 2), suffix.frames[0].sequence);
    var torn = try checkpoint.inspectSuffix(a, next[0 .. next.len - 1], 1, limits);
    defer torn.deinit(a);
    try std.testing.expectEqual(checkpoint.SuffixStatus.torn_final_frame, torn.status);
}

test "PF09 malformed fields, digest, identity and logical bounds fail closed" {
    const bytes = try checkpoint.encodeImage(a, &image, identity, limits);
    defer a.free(bytes);
    var mutation = try a.dupe(u8, bytes);
    defer a.free(mutation);
    mutation[12] = 1;
    try std.testing.expectError(error.InvalidCheckpoint, checkpoint.decodeImage(a, mutation, limits));
    @memcpy(mutation, bytes);
    mutation[16] ^= 1;
    try std.testing.expectError(error.ChecksumMismatch, checkpoint.decodeImage(a, mutation, limits));
    @memcpy(mutation, bytes);
    std.mem.writeInt(u32, mutation[56..60], 0xffff_ffff, .little);
    try std.testing.expectError(error.InvalidCheckpoint, checkpoint.decodeImage(a, mutation, limits));
    @memcpy(mutation, bytes);
    std.mem.writeInt(u64, mutation[48..56], 0, .little);
    try std.testing.expectError(error.InvalidCheckpoint, checkpoint.decodeImage(a, mutation, limits));
    var too_small = limits;
    too_small.max_image_bytes = bytes.len - 1;
    try std.testing.expectError(error.ImageLimitExceeded, checkpoint.decodeImage(a, bytes, too_small));
    too_small = limits;
    too_small.max_owned_bytes = 1;
    try std.testing.expectError(error.ImageLimitExceeded, checkpoint.decodeImage(a, bytes, too_small));
    too_small = limits;
    too_small.max_image_bytes = 140 + 161 - 1;
    var empty_identity = identity;
    empty_identity.sequence = 0;
    const empty_image: dto.Image = .{};
    try std.testing.expectError(error.ImageLimitExceeded, checkpoint.encodeImage(a, &empty_image, empty_identity, too_small));
    const manifest = checkpoint.encodeManifest(.{ .identity = identity, .image_length = bytes.len, .image_sha256 = .{0x99} ** 32 });
    var bad_manifest = manifest;
    bad_manifest[32] ^= 1;
    try std.testing.expectError(error.ChecksumMismatch, checkpoint.decodeManifest(&bad_manifest));
    const current = checkpoint.encodeCurrent(.{ .store_id = identity.store_id, .generation = 7, .manifest_sha256 = .{0x88} ** 32 });
    var bad_current = current;
    bad_current[32] ^= 1;
    try std.testing.expectError(error.ChecksumMismatch, checkpoint.decodeCurrent(&bad_current));
}

test "PF09 allocation failures roll back complete decode" {
    const bytes = try checkpoint.encodeImage(a, &image, identity, limits);
    defer a.free(bytes);
    try std.testing.checkAllAllocationFailures(a, struct {
        fn run(allocator: std.mem.Allocator, encoded: []const u8) !void {
            var result = try checkpoint.decodeImage(allocator, encoded, limits);
            defer result.deinit();
            try std.testing.expectEqual(@as(usize, 2), result.owned.image.branches.len);
        }
    }.run, .{bytes});
}

test "PF09 decode rejects combined DTO array cap before allocation" {
    const bytes = try checkpoint.encodeImage(a, &image, identity, limits);
    defer a.free(bytes);
    var tight = limits;
    const branch_bytes = image.branches.len * @sizeOf(dto.Branch);
    const receipt_bytes = image.receipts.len * @sizeOf(dto.Receipt);
    tight.max_owned_bytes = @max(branch_bytes, receipt_bytes);
    try std.testing.expect(branch_bytes + receipt_bytes > tight.max_owned_bytes);
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    try std.testing.expectError(error.ImageLimitExceeded, checkpoint.decodeImage(failing.allocator(), bytes, tight));
    try std.testing.expectEqual(@as(usize, 0), failing.alloc_index);
}

test "PF09 suffix distinguishes torn final frame from checksum corruption, kind and gaps" {
    const first = try frame.encode(a, .{ .kind = .transaction, .sequence = 2, .payload = "a" }, limits.max_frame_payload);
    defer a.free(first);
    const second = try frame.encode(a, .{ .kind = .transaction, .sequence = 3, .payload = "b" }, limits.max_frame_payload);
    defer a.free(second);
    const both = try std.mem.concat(a, u8, &.{ first, second });
    defer a.free(both);
    var suffix = try checkpoint.inspectSuffix(a, both, 1, limits);
    defer suffix.deinit(a);
    try std.testing.expectEqual(@as(usize, 2), suffix.frames.len);
    var torn = try checkpoint.inspectSuffix(a, both[0 .. both.len - 1], 1, limits);
    defer torn.deinit(a);
    try std.testing.expectEqual(checkpoint.SuffixStatus.torn_final_frame, torn.status);
    try std.testing.expectEqual(@as(usize, 1), torn.frames.len);
    const damaged = try a.dupe(u8, both);
    defer a.free(damaged);
    damaged[damaged.len - 1] ^= 1;
    try std.testing.expectError(error.InvalidSuffix, checkpoint.inspectSuffix(a, damaged, 1, limits));
    const wrong_kind = try frame.encode(a, .{ .kind = .catalog, .sequence = 2, .payload = "a" }, limits.max_frame_payload);
    defer a.free(wrong_kind);
    try std.testing.expectError(error.InvalidSuffix, checkpoint.inspectSuffix(a, wrong_kind, 1, limits));
    try std.testing.expectError(error.InvalidSuffix, checkpoint.inspectSuffix(a, wrong_kind[0..24], 1, limits));
    try std.testing.expectError(error.InvalidSuffix, checkpoint.inspectSuffix(a, second, 1, limits));
    try std.testing.expectError(error.InvalidSuffix, checkpoint.inspectSuffix(a, second[0..24], 1, limits));
}

test "PF09 publishes immutable generation and loads only CURRENT reference" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var initial_identity = identity;
    initial_identity.generation = 1;
    const bytes = try checkpoint.encodeImage(a, &image, initial_identity, limits);
    defer a.free(bytes);
    const published = try checkpoint.publish(a, std.testing.io, tmp.dir, bytes, initial_identity, "unit1", limits);
    try std.testing.expectEqual(@as(u64, bytes.len), published.image_length);
    var loaded = try checkpoint.load(a, std.testing.io, tmp.dir, identity.store_id, limits);
    defer loaded.deinit();
    try std.testing.expectEqual(@as(u64, 1), loaded.current.generation);
    try std.testing.expectEqual(@as(usize, 2), loaded.image.owned.image.branches.len);
    try std.testing.expectError(error.GenerationNotIncreasing, checkpoint.publish(a, std.testing.io, tmp.dir, bytes, initial_identity, "unit2", limits));
    try std.testing.expectError(error.StoreMismatch, checkpoint.load(a, std.testing.io, tmp.dir, .{0x99} ** 16, limits));
    const manifest_name = checkpoint.generationName("manifest-", initial_identity.generation);
    try tmp.dir.deleteFile(std.testing.io, &manifest_name);
    try std.testing.expectError(error.FileNotFound, checkpoint.load(a, std.testing.io, tmp.dir, identity.store_id, limits));
}

test "PF09 journal boundary checks fixed header and exact file size" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var log = try @import("rural").journal.Journal.open(a, std.testing.io, tmp.dir, "db", .{ .max_payload = 512, .max_log_bytes = 4096 });
    defer log.close();
    const boundary = try log.checkpointBoundary();
    try std.testing.expectEqual(@as(u64, 0), boundary.sequence);
    try std.testing.expectEqual(@as(u64, 96), boundary.journal_offset);
    try log.file.writePositionalAll(std.testing.io, "X", 0);
    try std.testing.expectError(error.RecoveryRequired, log.checkpointBoundary());
}

test "PF09 bounded file suffix binds store and exact offset without prefix scan" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var log = try @import("rural").journal.Journal.open(a, std.testing.io, tmp.dir, "db", .{ .max_payload = 512, .max_log_bytes = 4096 });
    defer log.close();
    const boundary = try log.checkpointBoundary();
    _ = try log.append(.transaction, "future-intent");
    var bound = identity;
    bound.store_id = boundary.store_id;
    bound.sequence = boundary.sequence;
    bound.journal_offset = boundary.journal_offset;
    var stream = try checkpoint.SuffixReader.init(a, std.testing.io, log.file, bound, limits);
    defer stream.deinit();
    const first = try stream.next();
    try std.testing.expectEqual(@as(u64, 1), first.frame.sequence);
    try std.testing.expectEqualStrings("future-intent", first.frame.payload);
    try std.testing.expect((try stream.next()) == .end);
    var wrong = bound;
    wrong.store_id[0] ^= 1;
    try std.testing.expectError(error.StoreMismatch, checkpoint.SuffixReader.init(a, std.testing.io, log.file, wrong, limits));
    wrong = bound;
    wrong.journal_offset += 1;
    var shifted = try checkpoint.SuffixReader.init(a, std.testing.io, log.file, wrong, limits);
    defer shifted.deinit();
    try std.testing.expectError(error.InvalidSuffix, shifted.next());
}

const PublicationFault = struct {
    threadlocal var step: usize = 0;
    threadlocal var fail_at: usize = 0;
    fn trip() bool {
        step += 1;
        return step == fail_at;
    }
    fn write(userdata: ?*anyopaque, file: std.Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) std.Io.File.WritePositionalError!usize {
        if (trip()) return error.InputOutput;
        return std.testing.io.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
    }
    fn sync(userdata: ?*anyopaque, file: std.Io.File) std.Io.File.SyncError!void {
        if (trip()) return error.InputOutput;
        return std.testing.io.vtable.fileSync(userdata, file);
    }
    fn rename(userdata: ?*anyopaque, old_dir: std.Io.Dir, old_path: []const u8, new_dir: std.Io.Dir, new_path: []const u8) std.Io.Dir.RenameError!void {
        if (trip()) return error.HardwareFailure;
        return std.testing.io.vtable.dirRename(userdata, old_dir, old_path, new_dir, new_path);
    }
    fn io() std.Io {
        var vtable = std.testing.io.vtable.*;
        vtable.fileWritePositional = write;
        vtable.fileSync = sync;
        vtable.dirRename = rename;
        // Returned pointer must outlive Io. Stored as static threadlocal below.
        fault_vtable = vtable;
        return .{ .userdata = std.testing.io.userdata, .vtable = &fault_vtable };
    }
    threadlocal var fault_vtable: std.Io.VTable = undefined;
};

test "PF09 every publication write sync rename and directory sync boundary preserves prior CURRENT" {
    var first_identity = identity;
    first_identity.generation = 1;
    const old_bytes = try checkpoint.encodeImage(a, &image, first_identity, limits);
    defer a.free(old_bytes);
    var next_identity = identity;
    next_identity.generation = 2;
    const new_bytes = try checkpoint.encodeImage(a, &image, next_identity, limits);
    defer a.free(new_bytes);
    for (1..13) |failure_step| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        _ = try checkpoint.publish(a, std.testing.io, tmp.dir, old_bytes, first_identity, "initial", limits);
        PublicationFault.step = 0;
        PublicationFault.fail_at = failure_step;
        const io = PublicationFault.io();
        const result = checkpoint.publish(a, io, tmp.dir, new_bytes, next_identity, "fault", limits);
        const expected: anyerror = if (failure_step >= 11) error.CheckpointPublicationUnknown else if (failure_step == 3 or failure_step == 7) error.HardwareFailure else error.InputOutput;
        try std.testing.expectError(expected, result);
        PublicationFault.fail_at = 0;
        var selected = try checkpoint.load(a, std.testing.io, tmp.dir, identity.store_id, limits);
        defer selected.deinit();
        try std.testing.expectEqual(if (failure_step == 12) @as(u64, 2) else 1, selected.current.generation);
    }
}

test "PF09 typed control receipt uses zero scope and head" {
    const controls = [_]dto.Receipt{.{ .receipt_epoch = 1, .sequence = 1, .branch_id = 0, .head = 0, .kind = .advance_versions, .request_id = .{0x11} ** 16, .request_hash = .{0x22} ** 32, .logical_request_hash = .{0x33} ** 32 }};
    const main = [_]dto.Branch{.{ .id = 1, .parent_id = null, .base_head = 0, .created_sequence = 0, .head = 0, .deleted = false, .records = &.{} }};
    const controls_image: dto.Image = .{ .sequence = 1, .branches = &main, .receipts = &controls };
    const encoded = try checkpoint.encodeImage(a, &controls_image, identity, limits);
    defer a.free(encoded);
    var decoded = try checkpoint.decodeImage(a, encoded, limits);
    defer decoded.deinit();
    try std.testing.expectEqualDeep(controls[0], decoded.owned.image.receipts[0]);
}

test "PF09 streaming reader every suffix truncation and complete corruption" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var log = try @import("rural").journal.Journal.open(a, std.testing.io, tmp.dir, "db", .{ .max_payload = 512, .max_log_bytes = 4096 });
    defer log.close();
    const boundary = try log.checkpointBoundary();
    var bound = identity;
    bound.store_id = boundary.store_id;
    bound.sequence = 0;
    bound.journal_offset = boundary.journal_offset;
    const valid = try frame.encode(a, .{ .kind = .transaction, .sequence = 1, .payload = "abc" }, limits.max_frame_payload);
    defer a.free(valid);
    for (0..valid.len + 1) |end| {
        try log.file.setLength(std.testing.io, boundary.journal_offset + end);
        try log.file.writePositionalAll(std.testing.io, valid[0..end], boundary.journal_offset);
        var reader = try checkpoint.SuffixReader.init(a, std.testing.io, log.file, bound, limits);
        defer reader.deinit();
        const next = try reader.next();
        if (end == 0) try std.testing.expect(next == .end) else if (end < valid.len) try std.testing.expect(next == .torn_final_frame) else {
            try std.testing.expectEqual(@as(u64, 1), next.frame.sequence);
            try std.testing.expect((try reader.next()) == .end);
        }
    }
    var corrupt = try a.dupe(u8, valid);
    defer a.free(corrupt);
    corrupt[corrupt.len - 1] ^= 1;
    try log.file.writePositionalAll(std.testing.io, corrupt, boundary.journal_offset);
    var bad_reader = try checkpoint.SuffixReader.init(a, std.testing.io, log.file, bound, limits);
    defer bad_reader.deinit();
    try std.testing.expectError(error.InvalidSuffix, bad_reader.next());
    const gap = try frame.encode(a, .{ .kind = .transaction, .sequence = 2, .payload = "abc" }, limits.max_frame_payload);
    defer a.free(gap);
    try log.file.writePositionalAll(std.testing.io, gap, boundary.journal_offset);
    var gap_reader = try checkpoint.SuffixReader.init(a, std.testing.io, log.file, bound, limits);
    defer gap_reader.deinit();
    try std.testing.expectError(error.InvalidSuffix, gap_reader.next());
    try log.file.setLength(std.testing.io, boundary.journal_offset + 24);
    try log.file.writePositionalAll(std.testing.io, gap[0..24], boundary.journal_offset);
    var partial_gap = try checkpoint.SuffixReader.init(a, std.testing.io, log.file, bound, limits);
    defer partial_gap.deinit();
    try std.testing.expectError(error.InvalidSuffix, partial_gap.next());
    const large = try frame.encode(a, .{ .kind = .transaction, .sequence = 1, .payload = &([_]u8{7} ** 200) }, limits.max_frame_payload);
    defer a.free(large);
    try log.file.setLength(std.testing.io, boundary.journal_offset + 65);
    try log.file.writePositionalAll(std.testing.io, large[0..65], boundary.journal_offset);
    var narrow = limits;
    narrow.max_suffix_bytes = 65;
    var partial_large = try checkpoint.SuffixReader.init(a, std.testing.io, log.file, bound, narrow);
    defer partial_large.deinit();
    try std.testing.expect((try partial_large.next()) == .torn_final_frame);
}

test "PF09 encode enforces logical owned-image cap before allocation" {
    var tight = limits;
    tight.max_owned_bytes = 1;
    try std.testing.expectError(error.ImageLimitExceeded, checkpoint.encodeImage(a, &image, identity, tight));
}

test "PF09 publication rejects absent predecessor and broken referenced files before write" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const no_predecessor_bytes = try checkpoint.encodeImage(a, &image, identity, limits);
    defer a.free(no_predecessor_bytes);
    try std.testing.expectError(error.GenerationRequiresCurrent, checkpoint.publish(a, std.testing.io, tmp.dir, no_predecessor_bytes, identity, "missing", limits));
    try std.testing.expectError(error.FileNotFound, tmp.dir.openFile(std.testing.io, &checkpoint.generationName("checkpoint-", identity.generation), .{}));

    var first_identity = identity;
    first_identity.generation = 1;
    const first_bytes = try checkpoint.encodeImage(a, &image, first_identity, limits);
    defer a.free(first_bytes);
    _ = try checkpoint.publish(a, std.testing.io, tmp.dir, first_bytes, first_identity, "first", limits);
    var second_identity = identity;
    second_identity.generation = 2;
    const second_bytes = try checkpoint.encodeImage(a, &image, second_identity, limits);
    defer a.free(second_bytes);
    try tmp.dir.deleteFile(std.testing.io, &checkpoint.generationName("manifest-", 1));
    try std.testing.expectError(error.FileNotFound, checkpoint.publish(a, std.testing.io, tmp.dir, second_bytes, second_identity, "broken", limits));
    try std.testing.expectError(error.FileNotFound, tmp.dir.openFile(std.testing.io, &checkpoint.generationName("checkpoint-", 2), .{}));
}

test "PF09 corrupt predecessor image and lost CURRENT cannot be advanced" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var first = identity;
    first.generation = 1;
    var second = identity;
    second.generation = 2;
    const first_bytes = try checkpoint.encodeImage(a, &image, first, limits);
    defer a.free(first_bytes);
    const second_bytes = try checkpoint.encodeImage(a, &image, second, limits);
    defer a.free(second_bytes);
    _ = try checkpoint.publish(a, std.testing.io, tmp.dir, first_bytes, first, "first", limits);
    const first_name = checkpoint.generationName("checkpoint-", 1);
    const damaged = try tmp.dir.openFile(std.testing.io, &first_name, .{ .mode = .read_write, .follow_symlinks = false });
    try damaged.writePositionalAll(std.testing.io, "X", checkpoint.image_header_size);
    damaged.close(std.testing.io);
    try std.testing.expectError(error.ChecksumMismatch, checkpoint.publish(a, std.testing.io, tmp.dir, second_bytes, second, "second", limits));
    try std.testing.expectError(error.FileNotFound, tmp.dir.openFile(std.testing.io, &checkpoint.generationName("checkpoint-", 2), .{}));
    try tmp.dir.deleteFile(std.testing.io, "CURRENT");
    try std.testing.expectError(error.GenerationRequiresCurrent, checkpoint.publish(a, std.testing.io, tmp.dir, second_bytes, second, "lost", limits));
    try std.testing.expectError(error.FileNotFound, checkpoint.load(a, std.testing.io, tmp.dir, identity.store_id, limits));
    // With no CURRENT, generation one can replace the unselected orphan.
    _ = try checkpoint.publish(a, std.testing.io, tmp.dir, first_bytes, first, "orphan", limits);
    var restored = try checkpoint.load(a, std.testing.io, tmp.dir, identity.store_id, limits);
    defer restored.deinit();
    try std.testing.expectEqual(first.generation, restored.current.generation);
    try std.testing.expectEqualDeep(receipts[0], restored.image.owned.image.receipts[0]);
}
