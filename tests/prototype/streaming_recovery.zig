//! Eight-frame native correctness fixtures; no scale or constant-Engine-memory claim.
const std = @import("std");
const rural = @import("rural");
const a = std.testing.allocator;
const io = std.testing.io;
const journal_options: rural.journal.Options = .{ .max_payload = 2048, .max_log_bytes = 16384 };
const frame_bound = 2048 + rural.log_frame.header_size;

// Journal-only refusal oracle. Existing Engine allocations use their own owner.
const FrameAllocator = struct {
    backing: std.mem.Allocator,
    fn allocator(self: *FrameAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn owner(raw: *anyopaque) *FrameAllocator { return @ptrCast(@alignCast(raw)); }
    fn alloc(raw: *anyopaque, n: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        if (n > frame_bound) return null;
        return owner(raw).backing.rawAlloc(n, alignment, ra);
    }
    fn resize(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, n: usize, ra: usize) bool {
        return n <= frame_bound and owner(raw).backing.rawResize(memory, alignment, n, ra);
    }
    fn remap(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        if (n > frame_bound) return null;
        return owner(raw).backing.rawRemap(memory, alignment, n, ra);
    }
    fn free(raw: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        owner(raw).backing.rawFree(memory, alignment, ra);
    }
};

test "full journal open admits eight literal frames without whole log allocation" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var journal = try rural.journal.Journal.open(a, io, tmp.dir, "frames", journal_options);
    var owned = true; defer if (owned) journal.close();
    const identity = try journal.storeId();
    const payload = [_]u8{'x'} ** 512;
    for (0..8) |i| try std.testing.expectEqual(@as(u64, i + 1), try journal.append(.transaction, &payload));
    journal.close(); owned = false;
    var capped: FrameAllocator = .{ .backing = a };
    var reopened = try rural.journal.Journal.open(capped.allocator(), io, tmp.dir, "frames", journal_options);
    defer reopened.close();
    try std.testing.expectEqual(@as(u64, 8), reopened.lastSequence());
    try std.testing.expectEqualDeep(identity, try reopened.storeId());
    const limits: rural.checkpoint.Limits = .{ .max_branches = 2, .max_receipts = 1024,
        .max_records_per_branch = 16, .max_key_bytes = 128, .max_value_bytes = 1024,
        .max_suffix_bytes = 16384, .max_frame_payload = 2048 };
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory,
        rural.checkpoint.SuffixReader.initFullJournal(failing.allocator(), &reopened, limits));
    var reader = try rural.checkpoint.SuffixReader.initFullJournal(capped.allocator(), &reopened, limits);
    defer reader.deinit();
    for (1..9) |sequence| {
        const next = try reader.next();
        try std.testing.expect(next == .frame);
        try std.testing.expectEqual(@as(u64, sequence), next.frame.sequence);
        try std.testing.expect(std.mem.eql(u8, &payload, next.frame.payload));
    }
    try std.testing.expect((try reader.next()) == .end);
    const bytes = try tmp.dir.readFileAlloc(io, "frames/journal.log", a, .limited(16384)); defer a.free(bytes);
    try std.testing.expect(bytes.len > frame_bound);
    const reference = try rural.journal.validateSnapshot(bytes, journal_options.max_payload);
    try std.testing.expectEqual(@as(u64, 8), reference.last_sequence);
    try std.testing.expectEqualDeep(identity, reference.store_id);
    // Deterministic observed change after admission; never accept a different file.
    try reopened.file.writePositionalAll(io, "X", reopened.size);
    try reopened.file.sync(io);
    try std.testing.expectError(error.JournalChangedDuringRead, reader.next());
}

test "actual full recovery owns literal values beyond reusable frame payload" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    const options: rural.database.Options = .{ .journal = journal_options,
        .state = .{ .max_receipts = 1024, .max_records_per_branch = 16, .max_branches = 2,
            .max_mutations = 8, .max_key_bytes = 128, .max_value_bytes = 1024, .max_request_bytes = 2048 } };
    var db = try rural.database.Database.open(a, io, tmp.dir, "database", options);
    var owned = true; defer if (owned) db.close();
    const original = try db.status();
    const keys = [_][]const u8{ "a", "b", "c", "d", "e", "f", "g", "h" };
    for (0..8) |i| {
        const value = [_]u8{@as(u8, 'a') + @as(u8, @intCast(i))} ** 512;
        const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = i,
            .mutations = &.{.{ .put = .{ .key = keys[i], .value = &value } }} } };
        _ = try db.transact(original.store_id, .{ .receipt_epoch = original.receipt_epoch,
            .context = (try db.status()).context, .request_id = .{@as(u8, @intCast(i + 1))} ** 16,
            .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
    }
    db.close(); owned = false;
    db = try rural.database.Database.open(a, io, tmp.dir, "database", options); owned = true;
    try std.testing.expectEqual(@as(u64, 8), (try db.status()).sequence);
    try std.testing.expectEqualDeep(original.store_id, (try db.status()).store_id);
    var root = try db.snapshot(1, (try db.status()).context); defer root.deinit();
    for (keys, 0..) |key, i| {
        const literal = [_]u8{@as(u8, 'a') + @as(u8, @intCast(i))} ** 512;
        try std.testing.expect(std.mem.eql(u8, &literal, root.get(key).?));
    }
    // Own the recovered root through Database close; no reader payload may escape.
    db.close(); owned = false;
    for (keys, 0..) |key, i| {
        const literal = [_]u8{@as(u8, 'a') + @as(u8, @intCast(i))} ** 512;
        try std.testing.expect(std.mem.eql(u8, &literal, root.get(key).?));
    }
}

// Four bounded refusals retain the original bytes; no repair/adoption occurs.
test "streamed inspection preserves torn and corrupt refusal boundaries" {
    const names = [_][]const u8{ "short-header", "short-frame", "bad-checksum", "sequence-gap" };
    const reasons = [_]rural.journal.RecoveryReason{ .incomplete_header, .incomplete_frame, .invalid_frame, .sequence_mismatch };
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    for (names, reasons, 0..) |name, reason, case| {
        var journal = try rural.journal.Journal.open(a, io, tmp.dir, name, journal_options);
        var owned = true; defer if (owned) journal.close();
        _ = try journal.append(.transaction, "literal");
        const boundary = rural.journal.file_header_size;
        const original_size = journal.size;
        const final_size: u64 = switch (case) {
            0 => 3,
            1 => original_size - 1,
            else => original_size,
        };
        if (case == 3) {
            const gap = try rural.log_frame.encode(a, .{ .kind = .transaction, .sequence = 3, .payload = "literal" }, 2048);
            defer a.free(gap);
            try journal.file.writePositionalAll(io, gap, boundary);
        } else if (case == 2) try journal.file.writePositionalAll(io, "X", original_size - 1)
        else try journal.file.setLength(io, final_size);
        try journal.file.sync(io);
        journal.close(); owned = false;
        var reopened = try rural.journal.Journal.open(a, io, tmp.dir, name, journal_options);
        defer reopened.close();
        try std.testing.expect(reopened.recovery == .required);
        const issue = reopened.recovery.required;
        try std.testing.expectEqual(reason, issue.reason);
        try std.testing.expectEqual(@as(u64, if (case == 0) 0 else boundary), issue.offset);
        try std.testing.expectEqual(@as(u64, 0), issue.last_sequence);
        try std.testing.expectEqual(final_size, issue.file_bytes.?);
        try std.testing.expectEqual(final_size, (try reopened.file.stat(io)).size);
        try std.testing.expectError(error.RecoveryRequired, reopened.append(.transaction, "no"));
    }
}

test "full recovery retains valid nontransaction refusal" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    const options: rural.database.Options = .{ .journal = journal_options,
        .state = .{ .max_receipts = 1024, .max_records_per_branch = 16, .max_branches = 2,
            .max_mutations = 8, .max_key_bytes = 128, .max_value_bytes = 1024, .max_request_bytes = 2048 } };
    var db = try rural.database.Database.open(a, io, tmp.dir, "unsupported", options);
    db.close();
    var journal = try rural.journal.Journal.open(a, io, tmp.dir, "unsupported", journal_options);
    var owned = true; defer if (owned) journal.close();
    _ = try journal.append(.catalog, "unsupported durable operation");
    journal.close(); owned = false;
    try std.testing.expectError(error.UnsupportedDurableRecord,
        rural.database.Database.open(a, io, tmp.dir, "unsupported", options));
    // Refusal released journal resources; exact original record is still present.
    var reopened = try rural.journal.Journal.open(a, io, tmp.dir, "unsupported", journal_options);
    defer reopened.close();
    try std.testing.expectEqual(@as(u64, 1), reopened.lastSequence());
}

const CancelRead = struct {
    threadlocal var target: ?std.Io.File.Handle = null;
    fn read(userdata: ?*anyopaque, file: std.Io.File, data: []const []u8, offset: u64) std.Io.File.ReadPositionalError!usize {
        if (target == file.handle) return error.Canceled;
        return std.testing.io.vtable.fileReadPositional(userdata, file, data, offset);
    }
};

test "full frame reader cancellation does not consume a frame or close owner" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    var vtable = io.vtable.*;
    vtable.fileReadPositional = CancelRead.read;
    const wrapped: std.Io = .{ .userdata = io.userdata, .vtable = &vtable };
    var journal = try rural.journal.Journal.open(a, wrapped, tmp.dir, "canceled", journal_options);
    defer journal.close();
    _ = try journal.append(.transaction, "literal");
    const limits: rural.checkpoint.Limits = .{ .max_branches = 2, .max_receipts = 1024,
        .max_records_per_branch = 16, .max_key_bytes = 128, .max_value_bytes = 1024,
        .max_suffix_bytes = 16384, .max_frame_payload = 2048 };
    var reader = try rural.checkpoint.SuffixReader.initFullJournal(a, &journal, limits);
    defer reader.deinit();
    defer CancelRead.target = null;
    CancelRead.target = journal.file.handle;
    try std.testing.expectError(error.Canceled, reader.next());
    CancelRead.target = null;
    const next = try reader.next();
    try std.testing.expect(next == .frame);
    try std.testing.expectEqual(@as(u64, 1), next.frame.sequence);
    try std.testing.expect(std.mem.eql(u8, "literal", next.frame.payload));
    try std.testing.expect((try reader.next()) == .end);
    try std.testing.expectEqual(@as(u64, 1), journal.lastSequence());
}

test "three transaction compacted checkpoint suffix preserves literal state and source bytes" {
    var tmp = std.testing.tmpDir(.{}); defer tmp.cleanup();
    const options: rural.database.Options = .{ .journal = journal_options,
        .state = .{ .max_receipts = 1024, .max_records_per_branch = 16, .max_branches = 2,
            .max_mutations = 8, .max_key_bytes = 128, .max_value_bytes = 1024, .max_request_bytes = 2048 } };
    var db = try rural.database.Database.open(a, io, tmp.dir, "source", options);
    var owned = true; defer if (owned) db.close();
    const original = try db.status();
    const keys = [_][]const u8{ "a", "b", "c" };
    const values = [_][]const u8{ "first", "second", "suffix" };
    var checkpoint_sequence: u64 = 0;
    for (keys, values, 0..) |key, value, i| {
        const command: rural.state_engine.Command = .{ .batch = .{ .branch_id = 1, .expected_head = i,
            .mutations = &.{.{ .put = .{ .key = key, .value = value } }} } };
        _ = try db.transact(original.store_id, .{ .receipt_epoch = original.receipt_epoch,
            .context = (try db.status()).context, .request_id = .{@as(u8, @intCast(i + 1))} ** 16,
            .request_hash = rural.state_engine.Engine.hashCommand(command), .command = command });
        if (i == 1) {
            var nonce: [8]u8 = "tinyv003".*;
            const published = try db.publishCheckpoint(&nonce);
            checkpoint_sequence = published.identity.sequence;
        }
    }
    db.close(); owned = false;
    const before = try tmp.dir.readFileAlloc(io, "source/journal.log", a, .limited(16384)); defer a.free(before);
    const compacted = try rural.compact.intoNewDirectory(a, io, tmp.dir, "source", tmp.dir, "target",
        .{ .max_payload = 2048, .max_log_bytes = 16384, .max_image_bytes = 262144 });
    try std.testing.expectEqual(@as(u64, 2), checkpoint_sequence);
    try std.testing.expectEqual(checkpoint_sequence, compacted.base_sequence);
    const after = try tmp.dir.readFileAlloc(io, "source/journal.log", a, .limited(16384)); defer a.free(after);
    try std.testing.expect(std.mem.eql(u8, before, after));
    const max_backup_bytes = 262144;
    const target_before = try tmp.dir.readFileAlloc(io, "target/journal.log", a, .limited(16384)); defer a.free(target_before);
    {
        var target = try rural.database.Database.open(a, io, tmp.dir, "target", options); defer target.close();
        const status = try target.status();
        try std.testing.expectEqual(@as(u64, 3), status.sequence);
        try std.testing.expectEqualDeep(original.store_id, status.store_id);
        try std.testing.expectEqual(@as(u64, 2), target.backend.wal.journal.base_sequence);
        var root = try target.snapshot(1, status.context); defer root.deinit();
        for (keys, values) |key, value| try std.testing.expect(std.mem.eql(u8, value, root.get(key).?));
        _ = try rural.backup.create(a, io, &target, tmp.dir, "checkpoint.backup", .{ .max_backup_bytes = max_backup_bytes });
    }
    var restored = try rural.restore.intoNewDirectory(a, io, tmp.dir, "checkpoint.backup", "restored", options, max_backup_bytes);
    defer restored.database.close();
    const restored_status = try restored.database.status();
    try std.testing.expectEqual(@as(u64, 3), restored_status.sequence);
    try std.testing.expect(!std.mem.eql(u8, &original.store_id, &restored_status.store_id));
    try std.testing.expectEqual(@as(u64, 4), restored_status.receipt_sequence_floor);
    var restored_root = try restored.database.snapshot(1, restored_status.context); defer restored_root.deinit();
    for (keys, values) |key, value| try std.testing.expect(std.mem.eql(u8, value, restored_root.get(key).?));

    const source_after_restore = try tmp.dir.readFileAlloc(io, "source/journal.log", a, .limited(16384)); defer a.free(source_after_restore);
    try std.testing.expect(std.mem.eql(u8, before, source_after_restore));
    const target_after_restore = try tmp.dir.readFileAlloc(io, "target/journal.log", a, .limited(16384)); defer a.free(target_after_restore);
    try std.testing.expect(std.mem.eql(u8, target_before, target_after_restore));

    const suffix_offset = rural.journal.file_header_size_v3;
    const checksum_offset = suffix_offset + rural.log_frame.semantic_header_size;
    const bad_checksum = "\n\x1b\"";
    try std.testing.expect(!std.mem.eql(u8, bad_checksum, target_before[checksum_offset..][0..bad_checksum.len]));
    {
        const file = try tmp.dir.openFile(io, "target/journal.log", .{ .mode = .read_write });
        defer file.close(io);
        try file.writePositionalAll(io, bad_checksum, checksum_offset);
        try file.sync(io);
    }
    {
        var bad = try rural.journal.Journal.open(a, io, tmp.dir, "target", journal_options); defer bad.close();
        try std.testing.expect(bad.recovery == .required);
        const issue = bad.recovery.required;
        try std.testing.expectEqual(rural.journal.RecoveryReason.invalid_frame, issue.reason);
        try std.testing.expectEqual(error.ChecksumMismatch, issue.frame_error.?);
        try std.testing.expectEqual(@as(u64, suffix_offset), issue.offset);
        try std.testing.expectEqual(checkpoint_sequence, issue.last_sequence);
    }
    try std.testing.expectError(error.RecoveryRequired,
        rural.database.Database.open(a, io, tmp.dir, "target", options));
    const damaged = try tmp.dir.readFileAlloc(io, "target/journal.log", a, .limited(16384)); defer a.free(damaged);
    const damage_end = checksum_offset + bad_checksum.len;
    try std.testing.expect(std.mem.eql(u8, target_before[0..checksum_offset], damaged[0..checksum_offset]));
    try std.testing.expect(std.mem.eql(u8, bad_checksum, damaged[checksum_offset..damage_end]));
    try std.testing.expect(std.mem.eql(u8, target_before[damage_end..], damaged[damage_end..]));
}
