//! Single-owner local journal with OS-sync-before-success append semantics.
//! Callers serialize access. This is persistence framing, not a database engine.

const std = @import("std");
const builtin = @import("builtin");
const codec = @import("frame.zig");
const segments = @import("journal_segments.zig");
const faultio = @import("grove_fault_io.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const File = Io.File;
const Dir = Io.Dir;

pub const file_name = "journal.log";
pub const lock_name = "owner.lock";
pub const staging_prefix = ".rural-staging-";
pub const StoreId = [16]u8;
/// Default creation version. Compacted journals and rolled segments use the extended header.
pub const file_version: u32 = 4;
pub const file_version_compact: u32 = 5;
pub const file_header_payload_v2: usize = 32;
pub const file_header_payload_v3: usize = 48;
pub const file_header_size: usize = codec.header_size + file_header_payload_v2;
pub const file_header_size_v3: usize = codec.header_size + file_header_payload_v3;
pub const file_header_size_max: usize = file_header_size_v3;
const header_prefix = "RURALJNL\x04\x00\x00\x00\x00\x00\x00\x00";
/// Backup capture reads and writes the journal through this buffer. The image
/// is never allocated.
pub const capture_chunk_bytes: usize = 64 * 1024;

pub const Metadata = struct { store_id: StoreId, last_sequence: u64, base_sequence: u64 = 0, base_offset: u64 = 0 };
pub const CopiedLog = struct {
    journal_bytes: u64,
    store_id: StoreId,
    last_sequence: u64,
    checksum: [32]u8,
};

/// Clean journal prefix observed while the caller held exclusive access.
/// Bytes below `size` stay immutable for an append-only log: later appends
/// land at or after `size`, so a streaming copy of this prefix does not need
/// the writer gate.
pub const FrozenPrefix = struct {
    segment: u32 = 1,
    size: u64,
    store_id: StoreId,
    last_sequence: u64,
};
pub const CheckpointBoundary = struct { segment: u32, store_id: StoreId, sequence: u64, journal_offset: u64 };
pub const GroupFrame = struct { sequence: u64, kind: codec.RecordKind, payload: []const u8 };
pub const GroupAppend = struct { last_sequence: u64, sync_ns: u64 };

pub const SyncMode = enum {
    /// std.Io.File.sync; fsync with the standard POSIX threaded backend.
    /// This does not request macOS F_FULLFSYNC or certify power-loss survival.
    os_sync,
};

pub const TornTail = enum { refuse, repair_unacknowledged };
pub const TornTailFact = struct { truncated_bytes: u64, sequence: u64 };

pub const Options = struct {
    max_payload: usize,
    /// Includes the file header. Open/replay allocate at most this many bytes.
    max_log_bytes: usize,
    create_if_missing: bool = true,
    sync_mode: SyncMode = .os_sync,
    segment_bytes: ?u64 = null,
    torn_tail: TornTail = .refuse,
};

pub const RecoveryReason = enum {
    incomplete_header,
    invalid_header,
    unsupported_file_version,
    incomplete_frame,
    invalid_frame,
    sequence_mismatch,
    append_outcome_unknown,
    external_change,
};

pub const RecoveryIssue = struct {
    reason: RecoveryReason,
    /// First invalid frame/header, or the start of the failed append attempt.
    offset: u64,
    valid_bytes: u64,
    last_sequence: u64,
    /// Unknown after an I/O failure unless inspected separately.
    file_bytes: ?u64,
    frame_error: ?codec.DecodeError = null,
    io_error: ?anyerror = null,
};

pub const RecoveryStatus = union(enum) {
    clean,
    required: RecoveryIssue,
};

/// Owns an immutable copy of a validated journal at replay acquisition time.
/// Returned frame payloads borrow these bytes until deinit, not the Journal.
pub const Replay = struct {
    allocator: Allocator,
    bytes: []const u8,
    max_payload: usize,
    store_id: StoreId,
    last_sequence: u64,
    base_sequence: u64 = 0,
    base_offset: u64 = 0,
    header_size: usize = file_header_size,
    position: usize = file_header_size,

    pub fn next(self: *Replay) codec.DecodeError!?codec.Frame {
        if (self.position == self.bytes.len) return null;
        const decoded = try codec.decode(self.bytes[self.position..], self.max_payload);
        self.position += decoded.consumed;
        return decoded.frame;
    }

    pub fn deinit(self: *Replay) void {
        self.allocator.free(self.bytes);
        self.* = undefined;
    }
};

/// Move-only resource owner. Do not copy after opening or call concurrently.
/// `parent` remains caller-owned; the journal owns its child directory and files.
pub const Journal = struct {
    allocator: Allocator,
    io: Io,
    dir: Dir,
    file: File,
    lock_file: File,
    options: Options,
    recovery: RecoveryStatus,
    size: u64,
    last_sequence: u64,
    store_id: ?StoreId,
    /// True only when this open exclusively created `journal.log`.
    created: bool = false,
    /// Last sequence covered by a discarded prefix (0 for a full journal).
    base_sequence: u64 = 0,
    /// Original journal byte offset of that base (0 for a full journal).
    base_offset: u64 = 0,
    header_size: usize = file_header_size,
    segment: u32 = 1,
    first_segment: u32 = 1,
    closed: bool = false,
    failed_append: ?Boundary = null,
    torn_tail_repaired: ?TornTailFact = null,
    fault: faultio.State = .{},

    const Boundary = struct { size: u64, sequence: u64 };

    /// Opens one safe child component of a trusted, already durable parent.
    /// Files left by interrupted initialization are inspected, never reset.
    pub fn open(
        allocator: Allocator,
        io: Io,
        parent: Dir,
        directory_name: []const u8,
        options: Options,
    ) !Journal {
        if (builtin.os.tag != .macos and builtin.os.tag != .linux) {
            return error.UnsupportedPlatform;
        }
        try validateName(directory_name);
        if (options.max_log_bytes < file_header_size) return error.InvalidLimits;

        if (options.create_if_missing) {
            parent.createDir(io, directory_name, .fromMode(0o700)) catch |err| switch (err) {
                error.PathAlreadyExists => {},
                else => return err,
            };
        }
        const dir = try parent.openDir(io, directory_name, .{ .follow_symlinks = false, .iterate = true });
        errdefer dir.close(io);
        const lock_file = acquireOwnerLock(dir, io) catch |err| switch (err) {
            error.WouldBlock => return error.AlreadyOwned,
            else => return err,
        };
        errdefer lock_file.close(io);

        var segment_storage: [4096 * @sizeOf(u32)]u8 = undefined;
        var segment_allocator = std.heap.FixedBufferAllocator.init(&segment_storage);
        const numbers = try segments.list(segment_allocator.allocator(), io, dir);
        const active: u32 = if (numbers.len == 0) 1 else numbers[numbers.len - 1];
        const first: u32 = if (numbers.len == 0) 1 else numbers[0];
        var previous_sequence: u64 = 0;
        var first_store_id: ?StoreId = null;
        var logical_end: u64 = 0;
        var earlier_issue: ?RecoveryIssue = null;
        if (numbers.len >= 2) {
            for (numbers[0 .. numbers.len - 1]) |number| {
                var name_buf: [18]u8 = undefined;
                const prior = try dir.openFile(io, try segments.fileName(&name_buf, number), .{
                    .allow_directory = false,
                    .follow_symlinks = false,
                });
                defer prior.close(io);
                try regularSingleLink(prior, io);
                const checked = try inspectFileBounded(io, prior, options.max_log_bytes, options.max_payload);
                if (earlier_issue == null) {
                    if (checked.result.recovery == .required) {
                        earlier_issue = checked.result.recovery.required;
                    } else if ((first_store_id != null and !std.mem.eql(u8, &first_store_id.?, &checked.result.store_id.?)) or
                        (number > first and checked.result.base_offset != logical_end))
                    {
                        earlier_issue = .{ .reason = .invalid_header, .offset = 0, .valid_bytes = 0, .last_sequence = previous_sequence, .file_bytes = checked.size };
                    } else if (number > first and checked.result.base_sequence != previous_sequence) {
                        earlier_issue = .{ .reason = .sequence_mismatch, .offset = 0, .valid_bytes = 0, .last_sequence = previous_sequence, .file_bytes = checked.size };
                    }
                }
                if (number == first) first_store_id = checked.result.store_id;
                if (checked.result.recovery == .clean) {
                    logical_end = if (number == 1) checked.size else std.math.add(u64, checked.result.base_offset, checked.size - checked.result.header_size) catch return error.LogLimitExceeded;
                }
                previous_sequence = checked.result.last_sequence;
            }
        }
        var active_name_buf: [18]u8 = undefined;
        const active_name = try segments.fileName(&active_name_buf, active);
        var created = false;
        const file = if (options.create_if_missing and active == 1) blk: {
            const new_file = dir.createFile(io, file_name, .{
                .read = true,
                .truncate = false,
                .exclusive = true,
                .permissions = .fromMode(0o600),
            }) catch |err| switch (err) {
                error.PathAlreadyExists => break :blk try openExisting(dir, io, file_name),
                else => return err,
            };
            created = true;
            break :blk new_file;
        } else try openExisting(dir, io, active_name);
        errdefer file.close(io);
        try regularSingleLink(file, io);

        if (created) {
            var payload: [32]u8 = undefined;
            @memcpy(payload[0..16], header_prefix);
            // Unlike Io.random, this has no weaker fallback on entropy failure.
            try io.randomSecure(payload[16..32]);
            const header = try codec.encode(allocator, .{
                .kind = .catalog,
                .sequence = 0,
                .payload = &payload,
            }, payload.len);
            defer allocator.free(header);
            file.writePositionalAll(io, header, 0) catch return error.InitializationOutcomeUnknown;
            file.sync(io) catch return error.InitializationOutcomeUnknown;
        }

        // Sync directory entries even on reopen: a previous creator may have
        // crashed after creating them but before syncing the containing dirs.
        try lock_file.sync(io);
        try syncDirectory(dir, io);
        try syncDirectory(parent, io);

        var inspected = try inspectFileBounded(io, file, options.max_log_bytes, options.max_payload);
        if (earlier_issue == null and active > first and inspected.result.store_id != null) {
            if (!std.mem.eql(u8, &first_store_id.?, &inspected.result.store_id.?) or
                inspected.result.base_offset != logical_end)
            {
                earlier_issue = .{ .reason = .invalid_header, .offset = 0, .valid_bytes = 0, .last_sequence = previous_sequence, .file_bytes = inspected.size };
            } else if (inspected.result.base_sequence != previous_sequence) {
                earlier_issue = .{ .reason = .sequence_mismatch, .offset = 0, .valid_bytes = 0, .last_sequence = previous_sequence, .file_bytes = inspected.size };
            }
        }
        var repaired: ?TornTailFact = null;
        if (options.torn_tail == .repair_unacknowledged and earlier_issue == null and inspected.result.recovery == .required) {
            const issue = inspected.result.recovery.required;
            if (try repairableTail(io, file, inspected.size, issue, options.max_payload)) {
                const fact: TornTailFact = .{
                    .truncated_bytes = inspected.size - issue.valid_bytes,
                    .sequence = issue.last_sequence + 1,
                };
                file.setLength(io, issue.valid_bytes) catch return error.RepairOutcomeUnknown;
                file.sync(io) catch return error.RepairOutcomeUnknown;
                inspected = try inspectFileBounded(io, file, options.max_log_bytes, options.max_payload);
                if (inspected.result.recovery != .clean) return error.RepairOutcomeUnknown;
                repaired = fact;
            }
        }
        var result = inspected.result;
        if (earlier_issue) |issue| {
            result.recovery = .{ .required = issue };
        } else if (active > first and result.recovery == .clean and result.base_sequence != previous_sequence) {
            result.recovery = .{ .required = .{ .reason = .sequence_mismatch, .offset = 0, .valid_bytes = 0, .last_sequence = previous_sequence, .file_bytes = inspected.size } };
        }
        if (result.recovery == .clean) {
            // Complete frames from an unknown-outcome prior process become
            // OS-synced here before replay or new appends are allowed.
            try file.sync(io);
        }
        return .{
            .allocator = allocator,
            .io = io,
            .dir = dir,
            .file = file,
            .lock_file = lock_file,
            .options = options,
            .recovery = result.recovery,
            .size = inspected.size,
            .last_sequence = result.last_sequence,
            .store_id = result.store_id,
            .created = created,
            .torn_tail_repaired = repaired,
            .segment = active,
            .first_segment = first,
            .base_sequence = result.base_sequence,
            .base_offset = result.base_offset,
            .header_size = result.header_size,
        };
    }

    /// Opens a present segment read-only; the caller owns the returned handle.
    pub fn segmentFile(self: *Journal, k: u32) !Io.File {
        if (k < self.first_segment or k > self.segment) return error.UnknownSegment;
        var name: [18]u8 = undefined;
        const file = try self.dir.openFile(self.io, try segments.fileName(&name, k), .{
            .allow_directory = false,
            .follow_symlinks = false,
        });
        errdefer file.close(self.io);
        try regularSingleLink(file, self.io);
        return file;
    }

    pub fn close(self: *Journal) void {
        if (self.closed) return;
        self.file.close(self.io);
        // Closing releases the OS lock. Never unlink/recreate the lock inode.
        self.lock_file.close(self.io);
        self.dir.close(self.io);
        self.closed = true;
    }

    pub fn lastSequence(self: *const Journal) u64 {
        return self.last_sequence;
    }

    pub fn storeId(self: *const Journal) !StoreId {
        try self.requireReady();
        return self.store_id.?;
    }

    /// Caller holds the journal writer gate and the published engine snapshot.
    /// `freezeCheckpointBoundary` followed by `verifyCheckpointHeader`.
    pub fn checkpointBoundary(self: *Journal) !CheckpointBoundary {
        const boundary = try self.freezeCheckpointBoundary();
        self.verifyCheckpointHeader(boundary) catch |err| {
            if (err == error.RecoveryRequired) {
                self.recovery = .{ .required = .{ .reason = .external_change, .offset = 0, .valid_bytes = 0, .last_sequence = 0, .file_bytes = self.size } };
            }
            return err;
        };
        return boundary;
    }

    /// Exact clean boundary from one fstat and in-memory state; no read.
    /// Caller holds the journal writer gate.
    pub fn freezeCheckpointBoundary(self: *Journal) !CheckpointBoundary {
        try self.requireReady();
        try self.checkSize();
        return .{ .segment = self.segment, .store_id = self.store_id.?, .sequence = self.last_sequence, .journal_offset = self.size };
    }

    /// Checks the fixed file header against a frozen boundary with the same
    /// rules as recovery. Reads only the immutable header bytes and changes no
    /// journal state, so it runs without the writer gate; the caller poisons
    /// under the gate when it fails.
    pub fn verifyCheckpointHeader(self: *Journal, boundary: CheckpointBoundary) !void {
        var header: [file_header_size_max]u8 = undefined;
        const read = try self.file.readPositionalAll(self.io, &header, 0);
        var check: Validator = .{ .size = read, .max_payload = self.options.max_payload };
        const fields = check.fileHeader(header[0..@min(read, codec.header_size)]) catch return error.RecoveryRequired;
        if (codec.header_size + fields.payload_length > read) return error.RecoveryRequired;
        check.finishFileHeader(header[0..codec.header_size], fields, header[codec.header_size..][0..fields.payload_length]) catch
            return error.RecoveryRequired;
        if (!std.mem.eql(u8, &check.store_id, &boundary.store_id)) return error.RecoveryRequired;
    }

    pub fn nextSequence(self: *const Journal) !u64 {
        try self.requireReady();
        return std.math.add(u64, self.last_sequence, 1) catch error.SequenceExhausted;
    }

    pub fn append(self: *Journal, kind: codec.RecordKind, payload: []const u8) !u64 {
        return self.appendExpected(try self.nextSequence(), kind, payload);
    }

    /// Checks the caller's prepared sequence before allocating or doing I/O.
    /// On write/sync failure the result is unknown and all further appends stop.
    pub fn appendExpected(
        self: *Journal,
        expected_sequence: u64,
        kind: codec.RecordKind,
        payload: []const u8,
    ) !u64 {
        const sequence = try self.nextSequence();
        if (sequence != expected_sequence) return error.SequenceMismatch;
        if (payload.len > self.options.max_payload) return error.PayloadTooLarge;
        const frame_size = std.math.add(usize, codec.header_size, payload.len) catch
            return error.LogLimitExceeded;
        try self.maybeRoll(frame_size);
        const new_size = std.math.add(u64, self.size, frame_size) catch
            return error.LogLimitExceeded;
        if (new_size > self.options.max_log_bytes) return error.LogLimitExceeded;

        const encoded = try codec.encode(self.allocator, .{
            .kind = kind,
            .sequence = sequence,
            .payload = payload,
        }, self.options.max_payload);
        defer self.allocator.free(encoded);
        try self.checkSize();
        const previous: Boundary = .{ .size = self.size, .sequence = self.last_sequence };
        const faults = faultio.link(&self.fault);
        faultio.write(faults, self.io, self.file, .frame_write, encoded, self.size) catch |err| {
            self.poison(previous, err);
            return error.AppendOutcomeUnknown;
        };
        faultio.sync(faults, self.io, self.file, .file_sync) catch |err| {
            self.poison(previous, err);
            return error.AppendOutcomeUnknown;
        };
        self.size = new_size;
        self.last_sequence = sequence;
        faultio.observe(faults, .acknowledge);
        return sequence;
    }

    fn maybeRoll(self: *Journal, new_bytes: u64) !void {
        const limit = self.options.segment_bytes orelse return;
        const proposed = std.math.add(u64, self.size, new_bytes) catch return error.LogLimitExceeded;
        if (proposed <= limit or self.size <= self.header_size) return;
        if (self.segment == 1 and self.header_size == file_header_size_v3)
            return error.SegmentsUnsupported;
        try self.checkSize();
        const boundary: Boundary = .{ .size = self.size, .sequence = self.last_sequence };
        self.roll() catch |err| {
            self.poison(boundary, err);
            return error.AppendOutcomeUnknown;
        };
    }

    fn roll(self: *Journal) !void {
        const next = std.math.add(u32, self.segment, 1) catch return error.InvalidSegmentNumber;
        const logical_end = if (self.segment == 1) self.size else try std.math.add(u64, self.base_offset, self.size - self.header_size);
        var name_buf: [18]u8 = undefined;
        const name = try segments.fileName(&name_buf, next);
        var temp_buf: [22]u8 = undefined;
        const temp_name = try std.fmt.bufPrint(&temp_buf, "{s}.tmp", .{name});
        const file = try self.dir.createFile(self.io, temp_name, .{
            .read = true,
            .truncate = false,
            .exclusive = true,
            .permissions = .fromMode(0o600),
        });
        errdefer file.close(self.io);
        errdefer self.dir.deleteFile(self.io, temp_name) catch {};
        var payload: [file_header_payload_v3]u8 = @splat(0);
        @memcpy(payload[0..8], "RURALJNL");
        std.mem.writeInt(u32, payload[8..12], file_version_compact, .little);
        @memcpy(payload[16..32], &self.store_id.?);
        std.mem.writeInt(u64, payload[32..40], self.last_sequence, .little);
        std.mem.writeInt(u64, payload[40..48], logical_end, .little);
        const header = try codec.encode(self.allocator, .{
            .kind = .catalog,
            .sequence = 0,
            .payload = &payload,
        }, payload.len);
        defer self.allocator.free(header);
        try file.writePositionalAll(self.io, header, 0);
        try file.sync(self.io);
        try faultio.rename(faultio.link(&self.fault), self.io, self.dir, temp_name, name, false);
        errdefer self.dir.deleteFile(self.io, name) catch {};
        try syncDirectory(self.dir, self.io);
        self.file.close(self.io);
        self.file = file;
        self.segment = next;
        self.size = header.len;
        self.header_size = header.len;
        self.base_sequence = self.last_sequence;
        self.base_offset = logical_end;
    }

    /// Existing frame format, ordered writes, one sync. Every frame and the
    /// complete byte budget are reserved before the first write. A failed
    /// write or sync leaves the entire attempted suffix outcome unknown.
    pub fn appendGroupExpected(self: *Journal, items: []const GroupFrame) !GroupAppend {
        if (items.len == 0 or items.len > 32) return error.InvalidGroupSize;
        try self.requireReady();
        var sequence = self.last_sequence;
        var final_size = self.size;
        var payload_bytes: usize = 0;
        for (items) |item| {
            sequence = std.math.add(u64, sequence, 1) catch return error.SequenceExhausted;
            if (item.sequence != sequence) return error.SequenceMismatch;
            if (item.payload.len > self.options.max_payload) return error.PayloadTooLarge;
            payload_bytes = std.math.add(usize, payload_bytes, item.payload.len) catch return error.GroupIntentLimit;
            if (payload_bytes > 4 * 1024 * 1024) return error.GroupIntentLimit;
            const frame_size = std.math.add(usize, codec.header_size, item.payload.len) catch return error.LogLimitExceeded;
            final_size = std.math.add(u64, final_size, frame_size) catch return error.LogLimitExceeded;
            if (self.options.segment_bytes == null and final_size > self.options.max_log_bytes) return error.LogLimitExceeded;
        }
        const new_bytes = final_size - self.size;
        try self.maybeRoll(new_bytes);
        final_size = std.math.add(u64, self.size, new_bytes) catch return error.LogLimitExceeded;
        if (final_size > self.options.max_log_bytes) return error.LogLimitExceeded;
        try self.checkSize();
        const encoded = try self.allocator.alloc([]u8, items.len);
        defer self.allocator.free(encoded);
        var ready: usize = 0;
        defer for (encoded[0..ready]) |frame| self.allocator.free(frame);
        for (items, encoded) |item, *frame| {
            frame.* = try codec.encode(self.allocator, .{ .kind = item.kind, .sequence = item.sequence, .payload = item.payload }, self.options.max_payload);
            ready += 1;
        }
        const boundary: Boundary = .{ .size = self.size, .sequence = self.last_sequence };
        const faults = faultio.link(&self.fault);
        var offset = self.size;
        for (encoded) |frame| {
            faultio.write(faults, self.io, self.file, .frame_write, frame, offset) catch |err| {
                self.poison(boundary, err);
                return error.AppendOutcomeUnknown;
            };
            offset += frame.len;
        }
        const sync_start = Io.Clock.Timestamp.now(self.io, .awake);
        faultio.sync(faults, self.io, self.file, .file_sync) catch |err| {
            self.poison(boundary, err);
            return error.AppendOutcomeUnknown;
        };
        const sync_end = Io.Clock.Timestamp.now(self.io, .awake);
        self.size = final_size;
        self.last_sequence = sequence;
        faultio.observe(faults, .acknowledge);
        return .{ .last_sequence = sequence, .sync_ns = @intCast(sync_start.durationTo(sync_end).raw.nanoseconds) };
    }

    /// Copies and validates the complete log. No partial-prefix engine replay.
    /// The returned snapshot remains usable after append or Journal.close.
    pub fn replay(self: *Journal) !Replay {
        return self.replayBounded(self.options.max_log_bytes);
    }

    /// Caller cap is checked before allocation and never poisons a healthy log.
    pub fn replayBounded(self: *Journal, max_bytes: u64) !Replay {
        if (self.first_segment > 1) return error.SegmentsRetired;
        try self.requireReady();
        try self.checkSize();
        const maximum: usize = @intCast(@min(max_bytes, self.options.max_log_bytes));
        if (maximum < file_header_size or self.size > maximum) return error.LogLimitExceeded;
        const bytes = if (self.segment == 1)
            try readBounded(self.allocator, self.io, self.file, maximum)
        else blk: {
            var reader = try LogicalReader.init(self, self.segment, self.size, true);
            if (reader.size > maximum) return error.LogLimitExceeded;
            const image = try self.allocator.alloc(u8, reader.size);
            errdefer self.allocator.free(image);
            if (try reader.read(image, 0) != image.len) return error.FileChangedDuringRead;
            break :blk image;
        };
        errdefer self.allocator.free(bytes);
        const result = inspect(bytes, self.options.max_payload);
        if (result.recovery != .clean or result.last_sequence != self.last_sequence or
            !std.mem.eql(u8, &result.store_id.?, &self.store_id.?))
        {
            self.recovery = if (result.recovery != .clean) result.recovery else .{ .required = .{
                .reason = .external_change,
                .offset = 0,
                .valid_bytes = 0,
                .last_sequence = 0,
                .file_bytes = bytes.len,
            } };
            return error.RecoveryRequired;
        }
        return .{
            .allocator = self.allocator,
            .bytes = bytes,
            .max_payload = self.options.max_payload,
            .store_id = self.store_id.?,
            .last_sequence = self.last_sequence,
            .base_sequence = if (self.segment == 1) self.base_sequence else result.base_sequence,
            .base_offset = if (self.segment == 1) self.base_offset else result.base_offset,
            .header_size = if (self.segment == 1) self.header_size else result.header_size,
            .position = if (self.segment == 1) self.header_size else result.header_size,
        };
    }

    /// Caller cap is checked before any copy. Streaming does not allocate the image.
    pub fn admitCapture(self: *Journal, max_bytes: u64) !u64 {
        if (self.first_segment > 1) return error.SegmentsRetired;
        try self.requireReady();
        try self.checkSize();
        const maximum: u64 = @min(max_bytes, self.options.max_log_bytes);
        const size = if (self.segment == 1) self.size else blk: {
            const reader = try LogicalReader.init(self, self.segment, self.size, true);
            break :blk reader.size;
        };
        if (maximum < file_header_size or size > maximum) return error.LogLimitExceeded;
        return self.size;
    }

    /// Records the clean prefix. Caller holds exclusive journal access.
    pub fn freezePrefix(self: *Journal, max_bytes: u64) !FrozenPrefix {
        const size = try self.admitCapture(max_bytes);
        return .{ .size = size, .store_id = self.store_id.?, .last_sequence = self.last_sequence, .segment = self.segment };
    }

    /// Marks a frozen prefix unreadable. Caller holds exclusive journal access.
    pub fn poisonFrozenPrefix(self: *Journal, frozen: FrozenPrefix) void {
        self.recovery = .{ .required = .{
            .reason = .external_change,
            .offset = 0,
            .valid_bytes = 0,
            .last_sequence = frozen.last_sequence,
            .file_bytes = frozen.size,
        } };
    }

    /// Validated copy of the current journal image into `out` at `out_offset`.
    /// One fixed buffer. Caller holds exclusive journal access. A corrupt image
    /// poisons recovery the same way `replayBounded` does; a destination write
    /// error does not.
    pub fn copyValidated(self: *Journal, max_bytes: u64, out: File, out_offset: u64) !CopiedLog {
        const frozen = try self.freezePrefix(max_bytes);
        return self.copyPrefix(frozen, out, out_offset, true);
    }

    /// Streams `frozen` through one fixed buffer. Does not read or update
    /// journal sequence, size, or recovery: those fields can change once the
    /// caller has released exclusive access. A corrupt prefix returns
    /// `RecoveryRequired` without poisoning; the caller poisons under the gate.
    /// A destination write error does not poison either way.
    pub fn copyFrozenPrefix(self: *Journal, frozen: FrozenPrefix, out: File, out_offset: u64) !CopiedLog {
        return self.copyPrefix(frozen, out, out_offset, false);
    }

    fn copyPrefix(self: *Journal, frozen: FrozenPrefix, out: File, out_offset: u64, exclusive: bool) !CopiedLog {
        if (self.first_segment > 1) return error.SegmentsRetired;
        var reader = if (frozen.segment > 1 or (!exclusive and self.options.segment_bytes != null)) try LogicalReader.init(self, frozen.segment, frozen.size, exclusive) else null;
        const size_u64 = if (reader) |r| r.size else frozen.size;
        const size: usize = @intCast(size_u64);
        var image = std.crypto.hash.sha2.Sha256.init(.{});
        var chunk: [capture_chunk_bytes]u8 = undefined;
        var check: Validator = .{ .size = size, .max_payload = self.options.max_payload };

        // A validator step succeeds only on a complete 64-byte header.
        var file_header: [codec.header_size]u8 = undefined;
        const head = file_header[0..@min(size, codec.header_size)];
        if (try self.readCopy(&reader, head, 0) != head.len) return error.FileChangedDuringRead;
        const header_fields = check.fileHeader(head) catch return self.failCapture(exclusive, check.failure);
        var payload_buf: [file_header_payload_v3]u8 = undefined;
        const payload = payload_buf[0..header_fields.payload_length];
        if (payload.len != 0 and try self.readCopy(&reader, payload, codec.header_size) != payload.len)
            return error.FileChangedDuringRead;
        check.finishFileHeader(&file_header, header_fields, payload) catch return self.failCapture(exclusive, check.failure);
        image.update(&file_header);
        image.update(payload);
        try out.writePositionalAll(self.io, &file_header, out_offset);
        try out.writePositionalAll(self.io, payload, try destOffset(out_offset, codec.header_size));

        while (check.position < size) {
            const position = check.position;
            var frame_header: [codec.header_size]u8 = undefined;
            const frame_head = frame_header[0..@min(size - position, codec.header_size)];
            if (try self.readCopy(&reader, frame_head, position) != frame_head.len)
                return error.FileChangedDuringRead;
            const fields = check.frameHeader(frame_head) catch return self.failCapture(exclusive, check.failure);
            var sum = codec.PayloadChecksum.start(frame_header[0..codec.semantic_header_size]);
            image.update(&frame_header);
            try out.writePositionalAll(self.io, &frame_header, try destOffset(out_offset, position));
            var left = fields.payload_length;
            var at: usize = 0;
            while (left > 0) {
                const n = @min(left, chunk.len);
                const bytes = chunk[0..n];
                if (try self.readCopy(&reader, bytes, position + codec.header_size + at) != n)
                    return error.FileChangedDuringRead;
                sum.update(bytes);
                image.update(bytes);
                try out.writePositionalAll(self.io, bytes, try destOffset(out_offset, position + codec.header_size + at));
                left -= n;
                at += n;
            }
            check.finishFrame(&frame_header, fields, sum.finish()) catch return self.failCapture(exclusive, check.failure);
        }
        const sequence = check.sequence;
        const store_id = check.store_id;

        if (exclusive) {
            if ((try self.file.stat(self.io)).size != self.size) return error.FileChangedDuringRead;
            if (sequence != self.last_sequence or !std.mem.eql(u8, &store_id, &self.store_id.?)) {
                self.recovery = .{ .required = .{
                    .reason = .external_change,
                    .offset = 0,
                    .valid_bytes = 0,
                    .last_sequence = 0,
                    .file_bytes = self.size,
                } };
                return error.RecoveryRequired;
            }
        } else if (reader == null and (try self.file.stat(self.io)).size < frozen.size) {
            return error.FileChangedDuringRead;
        } else if (sequence != frozen.last_sequence or !std.mem.eql(u8, &store_id, &frozen.store_id)) {
            return error.RecoveryRequired;
        }
        return .{
            .journal_bytes = size_u64,
            .store_id = store_id,
            .last_sequence = sequence,
            .checksum = image.finalResult(),
        };
    }

    fn readCopy(self: *Journal, reader: *?LogicalReader, bytes: []u8, offset: u64) !usize {
        if (reader.*) |*r| return r.read(bytes, offset);
        return self.file.readPositionalAll(self.io, bytes, offset);
    }

    fn failCapture(self: *Journal, exclusive: bool, failure: Validator.Failure) error{RecoveryRequired} {
        if (!exclusive) return error.RecoveryRequired;
        return self.rejectCapture(failure.reason, failure.offset, failure.sequence, failure.frame_error);
    }

    fn rejectCapture(self: *Journal, reason: RecoveryReason, offset: usize, sequence: u64, frame_error: ?codec.DecodeError) error{RecoveryRequired} {
        self.recovery = .{ .required = .{
            .reason = reason,
            .offset = offset,
            .valid_bytes = offset,
            .last_sequence = sequence,
            .file_bytes = self.size,
            .frame_error = frame_error,
        } };
        return error.RecoveryRequired;
    }

    /// Explicitly abandons only this handle's failed, never-successful attempt.
    /// Not available after reopen: bytes cannot prove an old tail unacknowledged.
    /// The caller must not have published/acknowledged an append that returned error.
    pub fn discardFailedAppend(self: *Journal) !void {
        if (self.closed) return error.Closed;
        const boundary = self.failed_append orelse return error.CannotProveUnacknowledged;

        const bytes = try readBounded(self.allocator, self.io, self.file, self.options.max_log_bytes);
        defer self.allocator.free(bytes);
        if (bytes.len < boundary.size) return error.PrefixChanged;
        const prefix = inspect(bytes[0..@intCast(boundary.size)], self.options.max_payload);
        if (prefix.recovery != .clean or prefix.last_sequence != boundary.sequence or
            !std.mem.eql(u8, &prefix.store_id.?, &self.store_id.?))
        {
            return error.PrefixChanged;
        }
        self.file.setLength(self.io, boundary.size) catch |err| {
            self.poison(boundary, err);
            return error.RepairOutcomeUnknown;
        };
        self.file.sync(self.io) catch |err| {
            self.poison(boundary, err);
            return error.RepairOutcomeUnknown;
        };
        self.size = boundary.size;
        self.last_sequence = boundary.sequence;
        self.failed_append = null;
        self.recovery = .clean;
    }

    /// Explicit same-handle repair for a failed group. Preserve every complete
    /// validated frame in its attempted suffix; discard only an incomplete
    /// tail, then sync the retained prefix. A Database must still close and
    /// reopen to replay these frames before accepting another write.
    pub fn synchronizeFailedPrefix(self: *Journal) !u64 {
        if (self.closed) return error.Closed;
        const boundary = self.failed_append orelse return error.CannotProveUnacknowledged;
        const bytes = try readBounded(self.allocator, self.io, self.file, self.options.max_log_bytes);
        defer self.allocator.free(bytes);
        if (bytes.len < boundary.size) return error.PrefixChanged;
        const original = inspect(bytes[0..@intCast(boundary.size)], self.options.max_payload);
        if (original.recovery != .clean or original.last_sequence != boundary.sequence or
            !std.mem.eql(u8, &original.store_id.?, &self.store_id.?)) return error.PrefixChanged;
        var position: usize = @intCast(boundary.size);
        var sequence = boundary.sequence;
        while (position < bytes.len) {
            const decoded = codec.decode(bytes[position..], self.options.max_payload) catch |err| switch (err) {
                error.Incomplete => break,
                else => return error.InvalidFailedTail,
            };
            const next = std.math.add(u64, sequence, 1) catch return error.SequenceExhausted;
            if (decoded.frame.sequence != next or decoded.frame.kind != .transaction) return error.InvalidFailedTail;
            position += decoded.consumed;
            sequence = next;
        }
        self.file.setLength(self.io, position) catch |err| {
            self.poison(boundary, err);
            return error.RepairOutcomeUnknown;
        };
        self.file.sync(self.io) catch |err| {
            self.poison(boundary, err);
            return error.RepairOutcomeUnknown;
        };
        self.size = position;
        self.last_sequence = sequence;
        self.failed_append = null;
        self.recovery = .clean;
        return sequence;
    }

    fn requireReady(self: *const Journal) !void {
        if (self.closed) return error.Closed;
        if (self.recovery != .clean) return error.RecoveryRequired;
    }

    fn checkSize(self: *Journal) !void {
        const stat = try self.file.stat(self.io);
        if (stat.size != self.size or stat.nlink != 1 or stat.kind != .file) {
            self.recovery = .{ .required = .{
                .reason = .external_change,
                .offset = 0,
                .valid_bytes = 0,
                .last_sequence = 0,
                .file_bytes = stat.size,
            } };
            return error.RecoveryRequired;
        }
    }

    fn poison(self: *Journal, boundary: Boundary, cause: anyerror) void {
        self.failed_append = boundary;
        self.recovery = .{ .required = .{
            .reason = .append_outcome_unknown,
            .offset = boundary.size,
            .valid_bytes = boundary.size,
            .last_sequence = boundary.sequence,
            .file_bytes = null,
            .io_error = cause,
        } };
    }
};

// Fixed metadata bounds match the segment listing limit used by open.
const LogicalReader = struct {
    journal: *Journal,
    count: u32,
    sizes: [4096]u64 = undefined,
    size: usize = 0,
    exclusive: bool,

    fn init(journal: *Journal, count: u32, active_size: u64, exclusive: bool) !LogicalReader {
        if (count == 0 or count > 4096) return error.LogLimitExceeded;
        var reader: LogicalReader = .{ .journal = journal, .count = count, .exclusive = exclusive };
        for (0..count) |i| {
            var name: [18]u8 = undefined;
            const file = try openExisting(journal.dir, journal.io, try segments.fileName(&name, @intCast(i + 1)));
            defer file.close(journal.io);
            try regularSingleLink(file, journal.io);
            const actual = (try file.stat(journal.io)).size;
            const size = if (i + 1 == count) active_size else actual;
            if (actual < size or (exclusive and actual != size)) return error.FileChangedDuringRead;
            const skip: u64 = if (i == 0) 0 else file_header_size_v3;
            if (size < skip) return error.FileChangedDuringRead;
            reader.sizes[i] = size;
            const piece = std.math.cast(usize, size - skip) orelse return error.LogLimitExceeded;
            reader.size = std.math.add(usize, reader.size, piece) catch return error.LogLimitExceeded;
        }
        return reader;
    }

    fn read(self: *LogicalReader, bytes: []u8, offset: u64) !usize {
        var logical: u64 = 0;
        var done: usize = 0;
        for (0..self.count) |i| {
            const skip: u64 = if (i == 0) 0 else file_header_size_v3;
            const end = logical + self.sizes[i] - skip;
            if (offset + done < end and done < bytes.len) {
                var name: [18]u8 = undefined;
                const file = try openExisting(self.journal.dir, self.journal.io, try segments.fileName(&name, @intCast(i + 1)));
                defer file.close(self.journal.io);
                const before = try file.stat(self.journal.io);
                if (before.size < self.sizes[i] or ((self.exclusive or i + 1 < self.count) and before.size != self.sizes[i]))
                    return error.FileChangedDuringRead;
                const n: usize = @intCast(@min(bytes.len - done, end - (offset + done)));
                if (try file.readPositionalAll(self.journal.io, bytes[done..][0..n], skip + offset + done - logical) != n)
                    return error.FileChangedDuringRead;
                const after = try file.stat(self.journal.io);
                if (after.size < self.sizes[i] or ((self.exclusive or i + 1 < self.count) and after.size != before.size))
                    return error.FileChangedDuringRead;
                done += n;
            }
            logical = end;
        }
        return done;
    }
};

fn repairableTail(io: Io, file: File, size: u64, issue: RecoveryIssue, max_payload: usize) !bool {
    if (issue.reason != .incomplete_frame and issue.reason != .invalid_frame) return false;
    if (issue.offset != issue.valid_bytes or issue.valid_bytes >= size) return false;
    const next = std.math.add(u64, issue.last_sequence, 1) catch return false;
    const remaining = size - issue.valid_bytes;
    if (remaining < 24) return false;
    if (remaining < codec.header_size) {
        var prefix: [24]u8 = undefined;
        if (try file.readPositionalAll(io, &prefix, issue.valid_bytes) != prefix.len) return error.FileChangedDuringRead;
        return issue.reason == .incomplete_frame and std.mem.readInt(u64, prefix[16..24], .little) == next;
    }
    var header: [codec.header_size]u8 = undefined;
    if (try file.readPositionalAll(io, &header, issue.valid_bytes) != header.len) return error.FileChangedDuringRead;
    if (std.mem.readInt(u64, header[16..24], .little) != next) return false;
    const fields = codec.inspectHeader(&header, max_payload) catch return false;
    const length = std.math.add(u64, codec.header_size, fields.payload_length) catch return false;
    return if (issue.reason == .incomplete_frame) remaining < length else remaining == length;
}

fn destOffset(base: u64, pos: usize) error{LogLimitExceeded}!u64 {
    return std.math.add(u64, base, pos) catch error.LogLimitExceeded;
}

fn validateName(name: []const u8) !void {
    if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..") or
        std.mem.startsWith(u8, name, staging_prefix))
    {
        return error.InvalidDirectoryName;
    }
    for (name) |byte| {
        if (byte == '/' or byte == '\\' or byte == 0) return error.InvalidDirectoryName;
    }
}

fn regularSingleLink(file: File, io: Io) !void {
    const stat = try file.stat(io);
    if (stat.kind != .file or stat.nlink != 1) return error.UnsafeFile;
}

fn openExisting(dir: Dir, io: Io, name: []const u8) !File {
    return dir.openFile(io, name, .{
        .mode = .read_write,
        .allow_directory = false,
        .follow_symlinks = false,
    });
}

/// Returns the validated lock file with its exclusive lease held.
pub fn acquireOwnerLock(dir: Dir, io: Io) !File {
    const file = try openLock(dir, io);
    errdefer {
        file.unlock(io);
        file.close(io);
    }
    try regularSingleLink(file, io);
    return file;
}

fn openLock(dir: Dir, io: Io) !File {
    return dir.createFile(io, lock_name, .{
        .read = true,
        .truncate = false,
        .exclusive = true,
        .lock = .exclusive,
        .lock_nonblocking = true,
        .permissions = .fromMode(0o600),
    }) catch |err| switch (err) {
        error.PathAlreadyExists => dir.openFile(io, lock_name, .{
            .mode = .read_write,
            .allow_directory = false,
            .follow_symlinks = false,
            .lock = .exclusive,
            .lock_nonblocking = true,
        }),
        else => err,
    };
}

fn syncDirectory(dir: Dir, io: Io) !void {
    const descriptor = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer descriptor.close(io);
    try descriptor.sync(io);
}

const FileInspection = struct { size: usize, result: Inspection };

fn inspectFileBounded(io: Io, file: File, maximum: usize, max_payload: usize) !FileInspection {
    const before = try file.stat(io);
    if (before.size > maximum) return error.LogLimitExceeded;
    const size = std.math.cast(usize, before.size) orelse return error.LogLimitExceeded;
    const result = try inspectFilePrefix(io, file, size, max_payload);
    const after = try file.stat(io);
    if (after.kind != before.kind or after.nlink != before.nlink or after.size != before.size or
        after.mtime.nanoseconds != before.mtime.nanoseconds or after.ctime.nanoseconds != before.ctime.nanoseconds)
        return error.FileChangedDuringRead;
    return .{ .size = size, .result = result };
}

// Drives the same pure validator as inspect/copyFrozenPrefix. No log-sized heap.
fn inspectFilePrefix(io: Io, file: File, size: usize, max_payload: usize) !Inspection {
    var check: Validator = .{ .size = size, .max_payload = max_payload };
    var header: [codec.header_size]u8 = undefined;
    const head = header[0..@min(size, header.len)];
    if (try file.readPositionalAll(io, head, 0) != head.len) return error.FileChangedDuringRead;
    const fields = check.fileHeader(head) catch return rejectedSize(size, check.failure);
    var header_payload: [file_header_payload_v3]u8 = undefined;
    const payload = header_payload[0..fields.payload_length];
    if (try file.readPositionalAll(io, payload, codec.header_size) != payload.len) return error.FileChangedDuringRead;
    check.finishFileHeader(&header, fields, payload) catch return rejectedSize(size, check.failure);
    var chunk: [capture_chunk_bytes]u8 = undefined;
    while (check.position < size) {
        const position = check.position;
        const frame_head = header[0..@min(size - position, header.len)];
        if (try file.readPositionalAll(io, frame_head, position) != frame_head.len) return error.FileChangedDuringRead;
        const frame_fields = check.frameHeader(frame_head) catch return rejectedSize(size, check.failure);
        var sum = codec.PayloadChecksum.start(header[0..codec.semantic_header_size]);
        var left = frame_fields.payload_length;
        var offset: usize = 0;
        while (left != 0) {
            const n = @min(left, chunk.len);
            const part = chunk[0..n];
            if (try file.readPositionalAll(io, part, position + codec.header_size + offset) != n)
                return error.FileChangedDuringRead;
            sum.update(part);
            left -= n;
            offset += n;
        }
        check.finishFrame(&header, frame_fields, sum.finish()) catch return rejectedSize(size, check.failure);
    }
    return .{ .recovery = .clean, .last_sequence = check.sequence, .store_id = check.store_id, .base_sequence = check.base_sequence, .base_offset = check.base_offset, .header_size = check.position_after_header };
}

fn readBounded(allocator: Allocator, io: Io, file: File, maximum: usize) ![]u8 {
    const stat = try file.stat(io);
    if (stat.size > maximum) return error.LogLimitExceeded;
    const size = std.math.cast(usize, stat.size) orelse return error.LogLimitExceeded;
    const bytes = try allocator.alloc(u8, size);
    errdefer allocator.free(bytes);
    if (try file.readPositionalAll(io, bytes, 0) != size) return error.FileChangedDuringRead;
    if ((try file.stat(io)).size != stat.size) return error.FileChangedDuringRead;
    return bytes;
}

const Inspection = struct {
    recovery: RecoveryStatus,
    last_sequence: u64,
    store_id: ?StoreId = null,
    base_sequence: u64 = 0,
    base_offset: u64 = 0,
    header_size: usize = file_header_size,
};

/// Allocation-free validation of a full journal image, for backup/restore.
/// Admission of the image's total byte length belongs to the caller.
pub fn validateSnapshot(bytes: []const u8, max_payload: usize) error{InvalidJournal}!Metadata {
    const result = inspect(bytes, max_payload);
    if (result.recovery != .clean) return error.InvalidJournal;
    return .{
        .store_id = result.store_id.?,
        .last_sequence = result.last_sequence,
        .base_sequence = result.base_sequence,
        .base_offset = result.base_offset,
    };
}

fn invalid(
    bytes: []const u8,
    reason: RecoveryReason,
    offset: usize,
    last_sequence: u64,
    frame_error: ?codec.DecodeError,
) Inspection {
    return invalidSize(bytes.len, reason, offset, last_sequence, frame_error);
}

fn invalidSize(size: usize, reason: RecoveryReason, offset: usize, last_sequence: u64, frame_error: ?codec.DecodeError) Inspection {
    return .{ .last_sequence = last_sequence, .recovery = .{ .required = .{
        .reason = reason,
        .offset = offset,
        .valid_bytes = offset,
        .last_sequence = last_sequence,
        .file_bytes = size,
        .frame_error = frame_error,
    } } };
}

fn rejected(bytes: []const u8, failure: Validator.Failure) Inspection {
    return invalid(bytes, failure.reason, failure.offset, failure.sequence, failure.frame_error);
}

fn rejectedSize(size: usize, failure: Validator.Failure) Inspection {
    return invalidSize(size, failure.reason, failure.offset, failure.sequence, failure.frame_error);
}

fn inspect(bytes: []const u8, max_payload: usize) Inspection {
    var check: Validator = .{ .size = bytes.len, .max_payload = max_payload };
    const header = check.fileHeader(bytes[0..@min(bytes.len, codec.header_size)]) catch return rejected(bytes, check.failure);
    check.finishFileHeader(bytes[0..codec.header_size], header, bytes[codec.header_size..][0..header.payload_length]) catch
        return rejected(bytes, check.failure);
    while (check.position < bytes.len) {
        const frame = bytes[check.position..];
        const fields = check.frameHeader(frame[0..@min(frame.len, codec.header_size)]) catch return rejected(bytes, check.failure);
        var sum = codec.PayloadChecksum.start(frame[0..codec.semantic_header_size]);
        sum.update(frame[codec.header_size..][0..fields.payload_length]);
        check.finishFrame(frame[0..codec.header_size], fields, sum.finish()) catch return rejected(bytes, check.failure);
    }
    return .{
        .recovery = .clean,
        .last_sequence = check.sequence,
        .store_id = check.store_id,
        .base_sequence = check.base_sequence,
        .base_offset = check.base_offset,
        .header_size = check.position_after_header,
    };
}

/// The one journal validation rule set. Recovery and restore (`inspect`, over
/// an in-memory image) and the streaming backup copy (`copyPrefix`, over
/// bounded reads) both drive it, so they accept, reject and classify the same
/// bytes the same way. No I/O, no allocation. Each header step takes the
/// first min(remaining, 64) bytes and succeeds only on a complete header;
/// the caller supplies the payload bytes or their checksum.
const Validator = struct {
    /// Total image bytes.
    size: usize,
    max_payload: usize,
    position: usize = 0,
    sequence: u64 = 0,
    store_id: StoreId = undefined,
    base_sequence: u64 = 0,
    base_offset: u64 = 0,
    position_after_header: usize = file_header_size,
    failure: Failure = undefined,

    const Failure = struct { reason: RecoveryReason, offset: usize, sequence: u64, frame_error: ?codec.DecodeError };

    fn fail(self: *Validator, reason: RecoveryReason, frame_error: ?codec.DecodeError) error{Invalid} {
        self.failure = .{ .reason = reason, .offset = self.position, .sequence = self.sequence, .frame_error = frame_error };
        return error.Invalid;
    }

    /// File header fields; payload is at most `file_header_payload_v3` bytes.
    fn fileHeader(self: *Validator, head: []const u8) error{Invalid}!codec.HeaderFields {
        const fields = codec.inspectHeader(head, file_header_payload_v3) catch |err|
            return self.fail(if (err == error.Incomplete) .incomplete_header else .invalid_header, err);
        if (codec.header_size + fields.payload_length > self.size) return self.fail(.incomplete_header, error.Incomplete);
        return fields;
    }

    fn finishFileHeader(self: *Validator, head: []const u8, fields: codec.HeaderFields, payload: []const u8) error{Invalid}!void {
        var sum = codec.PayloadChecksum.start(head[0..codec.semantic_header_size]);
        sum.update(payload);
        if (!std.mem.eql(u8, head[codec.semantic_header_size..codec.header_size], &sum.finish()))
            return self.fail(.invalid_header, error.ChecksumMismatch);
        if (fields.kind != .catalog or fields.sequence != 0 or payload.len < 16 or !std.mem.eql(u8, payload[0..8], "RURALJNL"))
            return self.fail(.invalid_header, null);
        const version = std.mem.readInt(u32, payload[8..12], .little);
        if (version != file_version and version != file_version_compact)
            return self.fail(.unsupported_file_version, null);
        if ((version == file_version and payload.len == file_header_payload_v3) or
            (version == file_version_compact and payload.len == file_header_payload_v2))
            return self.fail(.unsupported_file_version, null);
        if (!std.mem.eql(u8, payload[12..16], "\x00\x00\x00\x00")) return self.fail(.invalid_header, null);
        if (version == file_version) {
            if (payload.len != file_header_payload_v2) return self.fail(.invalid_header, null);
            self.base_sequence = 0;
            self.base_offset = 0;
        } else {
            if (payload.len != file_header_payload_v3) return self.fail(.invalid_header, null);
            self.base_sequence = std.mem.readInt(u64, payload[32..40], .little);
            self.base_offset = std.mem.readInt(u64, payload[40..48], .little);
            if (self.base_sequence == 0 or self.base_offset < file_header_size) return self.fail(.invalid_header, null);
        }
        @memcpy(&self.store_id, payload[16..32]);
        self.sequence = self.base_sequence;
        self.position = codec.header_size + payload.len;
        self.position_after_header = self.position;
    }

    /// Frame header fields; the whole frame is inside the image.
    fn frameHeader(self: *Validator, head: []const u8) error{Invalid}!codec.HeaderFields {
        const fields = codec.inspectHeader(head, self.max_payload) catch |err|
            return self.fail(if (err == error.Incomplete) .incomplete_frame else .invalid_frame, err);
        if (codec.header_size + fields.payload_length > self.size - self.position) return self.fail(.incomplete_frame, error.Incomplete);
        return fields;
    }

    /// `digest` is SHA-256 over the semantic header and the payload.
    fn finishFrame(self: *Validator, head: []const u8, fields: codec.HeaderFields, digest: [32]u8) error{Invalid}!void {
        if (!std.mem.eql(u8, head[codec.semantic_header_size..codec.header_size], &digest))
            return self.fail(.invalid_frame, error.ChecksumMismatch);
        const next = std.math.add(u64, self.sequence, 1) catch return self.fail(.sequence_mismatch, null);
        if (fields.sequence != next) return self.fail(.sequence_mismatch, null);
        self.sequence = next;
        self.position += codec.header_size + fields.payload_length;
    }
};

const test_options: Options = .{ .max_payload = 1024, .max_log_bytes = 8192 };

test "real directory append reopen and replay ownership" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer journal.close();
    try std.testing.expect(journal.recovery == .clean);
    const store_id = try journal.storeId();
    try std.testing.expectEqual(@as(u64, 1), try journal.appendExpected(1, .transaction, "one"));
    try std.testing.expectEqual(@as(u64, 2), try journal.append(.catalog, "two"));
    journal.close();

    var reopened = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer reopened.close();
    try std.testing.expectEqual(@as(u64, 2), reopened.lastSequence());
    try std.testing.expectEqual(store_id, try reopened.storeId());
    var replay = try reopened.replay();
    defer replay.deinit();
    try std.testing.expectEqual(store_id, replay.store_id);
    try std.testing.expectEqual(@as(u64, 2), replay.last_sequence);
    reopened.close();
    const first = (try replay.next()).?;
    try std.testing.expectEqualStrings("one", first.payload);
    try std.testing.expectEqual(@as(u64, 1), first.sequence);
    try std.testing.expectEqualStrings("two", (try replay.next()).?.payload);
    try std.testing.expect((try replay.next()) == null);
}

test "exclusive owner rejects second handle and retains lock inode" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer journal.close();
    const inode = (try journal.lock_file.stat(std.testing.io)).inode;
    try std.testing.expectError(error.AlreadyOwned, Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options));
    journal.close();
    var reopened = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer reopened.close();
    try std.testing.expectEqual(inode, (try reopened.lock_file.stat(std.testing.io)).inode);
}

const OwnerLockStat = struct {
    threadlocal var duplicate: ?File = null;
    threadlocal var fail_stat: bool = false;

    fn stat(userdata: ?*anyopaque, file: File) File.StatError!File.Stat {
        const fd = std.posix.system.dup(file.handle);
        if (std.posix.errno(fd) != .SUCCESS) return error.SystemResources;
        duplicate = .{ .handle = @intCast(fd), .flags = file.flags };
        if (fail_stat) return error.AccessDenied;
        return std.testing.io.vtable.fileStat(userdata, file);
    }
};

fn expectRejectedOwnerUnlocks(comptime existing: bool) !void {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const alias = "second\n\x1b\"link";
    if (existing) {
        const file = try tmp.dir.createFile(io, lock_name, .{ .exclusive = true });
        file.close(io);
        try Dir.hardLink(tmp.dir, lock_name, tmp.dir, alias, io, .{});
    }

    var vtable = io.vtable.*;
    vtable.fileStat = OwnerLockStat.stat;
    OwnerLockStat.fail_stat = !existing;
    defer {
        if (OwnerLockStat.duplicate) |file| file.close(io);
        OwnerLockStat.duplicate = null;
        OwnerLockStat.fail_stat = false;
    }
    const hooked_io: Io = .{ .userdata = io.userdata, .vtable = &vtable };
    try std.testing.expectError(if (existing) error.UnsafeFile else error.AccessDenied, acquireOwnerLock(tmp.dir, hooked_io));
    if (existing) try tmp.dir.deleteFile(io, alias);

    const retained = OwnerLockStat.duplicate orelse return error.MissingDuplicate;
    const contender = try openExisting(tmp.dir, io, lock_name);
    defer contender.close(io);
    const corrected = try contender.stat(io);
    try std.testing.expectEqual((try retained.stat(io)).inode, corrected.inode);
    try std.testing.expectEqual(1, corrected.nlink);
    try std.testing.expect(try contender.tryLock(io, .exclusive));
}

test "owner lock with duplicated descriptor releases existing inode after validation failure" {
    try expectRejectedOwnerUnlocks(true);
}

test "owner lock with duplicated descriptor releases created inode after stat failure" {
    try expectRejectedOwnerUnlocks(false);
}

test "owner lock held by successful caller excludes independent contender" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const owner = try acquireOwnerLock(tmp.dir, io);
    defer owner.close(io);
    const contender = try openExisting(tmp.dir, io, lock_name);
    defer contender.close(io);
    try std.testing.expect(!try contender.tryLock(io, .exclusive));
}

test "bounds expected sequence and allocation failure do not modify journal" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const options: Options = .{ .max_payload = 3, .max_log_bytes = file_header_size + codec.header_size + 3 };
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer journal.close();
    try std.testing.expectError(error.SequenceMismatch, journal.appendExpected(2, .transaction, "x"));
    try std.testing.expectError(error.PayloadTooLarge, journal.append(.transaction, "long"));
    journal.allocator = std.testing.failing_allocator;
    try std.testing.expectError(error.OutOfMemory, journal.append(.transaction, "yes"));
    journal.allocator = std.testing.allocator;
    try std.testing.expectEqual(@as(u64, file_header_size), (try journal.file.stat(std.testing.io)).size);
    try std.testing.expectEqual(@as(u64, 1), try journal.append(.transaction, "yes"));
    try std.testing.expectError(error.LogLimitExceeded, journal.append(.transaction, ""));
    try std.testing.expect(journal.recovery == .clean);
}

test "reopened torn suffix requires recovery and is never truncated" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer journal.close();
    _ = try journal.append(.transaction, "ok");
    const boundary = journal.size;
    try journal.file.writePositionalAll(std.testing.io, "RURALWA", boundary);
    try journal.file.sync(std.testing.io);
    journal.close();
    var reopened = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer reopened.close();
    try std.testing.expectEqual(RecoveryReason.incomplete_frame, reopened.recovery.required.reason);
    try std.testing.expectEqual(boundary, reopened.recovery.required.valid_bytes);
    try std.testing.expectEqual(@as(u64, 1), reopened.recovery.required.last_sequence);
    try std.testing.expectError(error.RecoveryRequired, reopened.append(.transaction, "no"));
    try std.testing.expectError(error.RecoveryRequired, reopened.replay());
    try std.testing.expectError(error.CannotProveUnacknowledged, reopened.discardFailedAppend());
    try std.testing.expectEqual(boundary + 7, (try reopened.file.stat(std.testing.io)).size);
}

test "checksum corruption and sequence gaps cannot be skipped" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "corrupt", test_options);
    defer journal.close();
    _ = try journal.append(.transaction, "valid");
    const size = journal.size;
    try journal.file.writePositionalAll(std.testing.io, "X", file_header_size + codec.header_size);
    try journal.file.sync(std.testing.io);
    journal.close();
    var corrupt = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "corrupt", test_options);
    defer corrupt.close();
    try std.testing.expectEqual(RecoveryReason.invalid_frame, corrupt.recovery.required.reason);
    try std.testing.expectEqual(error.ChecksumMismatch, corrupt.recovery.required.frame_error.?);
    try std.testing.expectEqual(size, (try corrupt.file.stat(std.testing.io)).size);

    var gap = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "gap", test_options);
    defer gap.close();
    const encoded = try codec.encode(std.testing.allocator, .{ .kind = .transaction, .sequence = 3, .payload = "gap" }, 3);
    defer std.testing.allocator.free(encoded);
    try gap.file.writePositionalAll(std.testing.io, encoded, file_header_size);
    try gap.file.sync(std.testing.io);
    gap.close();
    var reopened = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "gap", test_options);
    defer reopened.close();
    try std.testing.expectEqual(RecoveryReason.sequence_mismatch, reopened.recovery.required.reason);
}

test "complete unknown-acknowledgement suffix is replayed" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer journal.close();
    _ = try journal.append(.transaction, "acknowledged");
    const encoded = try codec.encode(std.testing.allocator, .{ .kind = .transaction, .sequence = 2, .payload = "response lost" }, 32);
    defer std.testing.allocator.free(encoded);
    try journal.file.writePositionalAll(std.testing.io, encoded, journal.size);
    try journal.file.sync(std.testing.io);
    journal.close();
    var reopened = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer reopened.close();
    try std.testing.expect(reopened.recovery == .clean);
    try std.testing.expectEqual(@as(u64, 2), reopened.lastSequence());
    var replay = try reopened.replay();
    defer replay.deinit();
    _ = try replay.next();
    try std.testing.expectEqualStrings("response lost", (try replay.next()).?.payload);
}

test "partial initialization is reported without replacing existing bytes" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDir(std.testing.io, "db", .default_dir);
    const dir = try tmp.dir.openDir(std.testing.io, "db", .{});
    defer dir.close(std.testing.io);
    const file = try dir.createFile(std.testing.io, file_name, .{ .read = true, .exclusive = true });
    defer file.close(std.testing.io);
    try file.writePositionalAll(std.testing.io, "RUR", 0);
    try file.sync(std.testing.io);
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer journal.close();
    try std.testing.expectEqual(RecoveryReason.incomplete_header, journal.recovery.required.reason);
    try std.testing.expectEqual(@as(u64, 3), (try journal.file.stat(std.testing.io)).size);
}

test "invalid directory names and limits fail before creating resources" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_][]const u8{ "", ".", "..", "a/b", "a\\b", "a\x00b", ".rural-staging-partial" }) |name| {
        try std.testing.expectError(error.InvalidDirectoryName, Journal.open(std.testing.allocator, std.testing.io, tmp.dir, name, test_options));
    }
    try std.testing.expectError(error.InvalidLimits, Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "bad", .{ .max_payload = 1, .max_log_bytes = 1 }));
    try std.testing.expectError(error.FileNotFound, tmp.dir.openDir(std.testing.io, "bad", .{}));
}

test "oversized existing log is rejected before replay allocation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer journal.close();
    _ = try journal.append(.transaction, "existing");
    const size = journal.size;
    journal.close();
    try std.testing.expectError(error.LogLimitExceeded, Journal.open(std.testing.failing_allocator, std.testing.io, tmp.dir, "db", .{
        .max_payload = 1024,
        .max_log_bytes = file_header_size,
        .create_if_missing = false,
    }));
    var reopened = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer reopened.close();
    try std.testing.expectEqual(size, reopened.size);
    try std.testing.expectEqual(@as(u64, 1), reopened.lastSequence());
}

test "future file version requires recovery even with a valid checksum" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer journal.close();
    var payload: [32]u8 = undefined;
    @memcpy(payload[0..16], header_prefix);
    @memcpy(payload[16..32], &try journal.storeId());
    std.mem.writeInt(u32, payload[8..12], file_version_compact + 1, .little);
    const encoded = try codec.encode(std.testing.allocator, .{ .kind = .catalog, .sequence = 0, .payload = &payload }, payload.len);
    defer std.testing.allocator.free(encoded);
    try journal.file.writePositionalAll(std.testing.io, encoded, 0);
    try journal.file.sync(std.testing.io);
    journal.close();
    var reopened = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer reopened.close();
    try std.testing.expectEqual(RecoveryReason.unsupported_file_version, reopened.recovery.required.reason);
    try std.testing.expectError(error.RecoveryRequired, reopened.nextSequence());
    try std.testing.expectEqual(@as(u64, file_header_size), reopened.size);
}

test "legacy file version one is rejected without automatic upgrade" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer journal.close();
    const old_payload = "RURALJNL\x01\x00\x00\x00\x00\x00\x00\x00";
    const encoded = try codec.encode(std.testing.allocator, .{ .kind = .catalog, .sequence = 0, .payload = old_payload }, old_payload.len);
    defer std.testing.allocator.free(encoded);
    try journal.file.setLength(std.testing.io, 0);
    try journal.file.writePositionalAll(std.testing.io, encoded, 0);
    try journal.file.sync(std.testing.io);
    journal.close();
    var reopened = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer reopened.close();
    try std.testing.expectEqual(RecoveryReason.unsupported_file_version, reopened.recovery.required.reason);
    try std.testing.expectError(error.RecoveryRequired, reopened.storeId());
    try std.testing.expectEqual(@as(u64, encoded.len), reopened.size);
}

// Override only the two relevant Io vtable entries; all other calls retain the
// real testing backend/userdata. Failures act on a real temporary journal file.
const Faults = struct {
    const Mode = enum { none, partial_write, sync };
    threadlocal var mode: Mode = .none;
    threadlocal var target: ?File.Handle = null;
    threadlocal var journal: ?*Journal = null;
    threadlocal var sequence_at_sync: ?u64 = null;
    threadlocal var fail_directory_sync: bool = false;
    threadlocal var fail_entropy: bool = false;
    threadlocal var entropy_calls: usize = 0;

    fn randomSecure(userdata: ?*anyopaque, buffer: []u8) Io.RandomSecureError!void {
        entropy_calls += 1;
        if (fail_entropy) return error.EntropyUnavailable;
        return std.testing.io.vtable.randomSecure(userdata, buffer);
    }

    fn write(userdata: ?*anyopaque, file: File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) File.WritePositionalError!usize {
        if (target == file.handle and mode == .partial_write) {
            mode = .none;
            const prefix = data[0][0..@min(data[0].len, 13)];
            _ = try std.testing.io.vtable.fileWritePositional(userdata, file, &.{}, &.{prefix}, 1, offset);
            return error.InputOutput;
        }
        return std.testing.io.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
    }

    fn sync(userdata: ?*anyopaque, file: File) File.SyncError!void {
        if (fail_directory_sync) {
            const stat = file.stat(std.testing.io) catch return error.InputOutput;
            if (stat.kind == .directory) return error.InputOutput;
        }
        if (target == file.handle) {
            if (journal) |owner| sequence_at_sync = owner.lastSequence();
            if (mode == .sync) return error.InputOutput;
        }
        return std.testing.io.vtable.fileSync(userdata, file);
    }

    fn reset() void {
        mode = .none;
        target = null;
        journal = null;
        sequence_at_sync = null;
        fail_directory_sync = false;
        fail_entropy = false;
        entropy_calls = 0;
    }
};

test "partial append poisons handle and explicit same-handle discard is durable" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileWritePositional = Faults.write;
    vtable.fileSync = Faults.sync;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    defer Faults.reset();
    var journal = try Journal.open(std.testing.allocator, io, tmp.dir, "db", test_options);
    defer journal.close();
    _ = try journal.append(.transaction, "first");
    const boundary = journal.size;
    Faults.target = journal.file.handle;
    Faults.mode = .partial_write;
    try std.testing.expectError(error.AppendOutcomeUnknown, journal.append(.transaction, "second"));
    try std.testing.expectEqual(@as(u64, 1), journal.lastSequence());
    try std.testing.expectEqual(boundary + 13, (try journal.file.stat(io)).size);
    try std.testing.expectError(error.RecoveryRequired, journal.append(.transaction, "third"));
    try journal.discardFailedAppend();
    try std.testing.expectEqual(boundary, (try journal.file.stat(io)).size);
    try std.testing.expectEqual(@as(u64, 2), try journal.append(.transaction, "replacement"));
}

test "sync failure returns no success and sequence publishes only after sync" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = Faults.sync;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    defer Faults.reset();
    var journal = try Journal.open(std.testing.allocator, io, tmp.dir, "db", test_options);
    defer journal.close();
    Faults.target = journal.file.handle;
    Faults.journal = &journal;
    Faults.mode = .sync;
    try std.testing.expectError(error.AppendOutcomeUnknown, journal.append(.transaction, "unknown"));
    try std.testing.expectEqual(@as(u64, 0), Faults.sequence_at_sync.?);
    try std.testing.expectEqual(@as(u64, 0), journal.lastSequence());
    try std.testing.expectError(error.RepairOutcomeUnknown, journal.discardFailedAppend());
    try std.testing.expect(journal.recovery == .required);
    Faults.mode = .none;
    try journal.discardFailedAppend();
    try std.testing.expectEqual(@as(u64, 1), try journal.append(.transaction, "success"));
    try std.testing.expectEqual(@as(u64, 0), Faults.sequence_at_sync.?);
    try std.testing.expectEqual(@as(u64, 1), journal.lastSequence());
}

test "failed directory sync prevents open success and releases ownership" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileSync = Faults.sync;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    defer Faults.reset();
    Faults.fail_directory_sync = true;
    try std.testing.expectError(error.InputOutput, Journal.open(std.testing.allocator, io, tmp.dir, "db", test_options));
    Faults.fail_directory_sync = false;
    var reopened = try Journal.open(std.testing.allocator, io, tmp.dir, "db", test_options);
    defer reopened.close();
    try std.testing.expect(reopened.recovery == .clean);
    try std.testing.expectEqual(@as(u64, file_header_size), reopened.size);
    try std.testing.expectEqual(@as(u64, 1), try reopened.append(.transaction, "after sync"));
}

test "same-handle repair refuses a damaged successful prefix" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.fileWritePositional = Faults.write;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    defer Faults.reset();
    var journal = try Journal.open(std.testing.allocator, io, tmp.dir, "db", test_options);
    defer journal.close();
    _ = try journal.append(.transaction, "successful");
    Faults.target = journal.file.handle;
    Faults.mode = .partial_write;
    try std.testing.expectError(error.AppendOutcomeUnknown, journal.append(.transaction, "failed"));
    const damaged_size = (try journal.file.stat(io)).size;
    try journal.file.writePositionalAll(io, "X", file_header_size + codec.header_size);
    try std.testing.expectError(error.PrefixChanged, journal.discardFailedAppend());
    try std.testing.expectEqual(damaged_size, (try journal.file.stat(io)).size);
    try std.testing.expect(journal.recovery == .required);
}

test "store identity requires secure entropy only on new creation" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var vtable = std.testing.io.vtable.*;
    vtable.randomSecure = Faults.randomSecure;
    const io: Io = .{ .userdata = std.testing.io.userdata, .vtable = &vtable };
    defer Faults.reset();
    var journal = try Journal.open(std.testing.allocator, io, tmp.dir, "db", test_options);
    defer journal.close();
    const store_id = try journal.storeId();
    try std.testing.expectEqual(@as(usize, 1), Faults.entropy_calls);
    journal.close();
    Faults.fail_entropy = true;
    var reopened = try Journal.open(std.testing.allocator, io, tmp.dir, "db", test_options);
    defer reopened.close();
    try std.testing.expectEqual(store_id, try reopened.storeId());
    try std.testing.expectEqual(@as(usize, 1), Faults.entropy_calls);
    try std.testing.expectError(error.EntropyUnavailable, Journal.open(std.testing.allocator, io, tmp.dir, "other", test_options));
    try std.testing.expectEqual(@as(usize, 2), Faults.entropy_calls);
}

test "recovery and streaming backup classify every corruption and truncation identically" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer journal.close();
    _ = try journal.append(.transaction, "first");
    _ = try journal.append(.transaction, "second payload");
    _ = try journal.append(.transaction, "3");
    const clean = try readBounded(std.testing.allocator, std.testing.io, journal.file, test_options.max_log_bytes);
    defer std.testing.allocator.free(clean);
    const image = try std.testing.allocator.dupe(u8, clean);
    defer std.testing.allocator.free(image);
    const out = try tmp.dir.createFile(std.testing.io, "copy", .{ .read = true });
    defer out.close(std.testing.io);
    const frozen_identity = journal.store_id.?;
    var cases: usize = 0;
    // flip == clean.len: no corruption. Truncations cover the whole image for
    // the clean case and every length that ends within 64 bytes of the flip.
    var flip: usize = 0;
    while (flip <= clean.len) : (flip += 1) {
        @memcpy(image, clean);
        if (flip < clean.len) image[flip] ^= 0x5A;
        try journal.file.writePositionalAll(std.testing.io, image, 0);
        const first: usize = if (flip == clean.len) 0 else flip + 1;
        const last: usize = if (flip == clean.len) clean.len else @min(clean.len, flip + codec.header_size);
        var length = first;
        while (length <= last) : (length += 1) {
            cases += 1;
            const expected = inspect(image[0..length], test_options.max_payload);
            journal.recovery = .clean;
            const copied = journal.copyPrefix(.{ .size = length, .store_id = frozen_identity, .last_sequence = journal.last_sequence }, out, 0, true);
            switch (expected.recovery) {
                .clean => {
                    // A clean shorter prefix still ends before the owner's sequence.
                    if (length == clean.len) {
                        try std.testing.expectEqual(expected.last_sequence, (try copied).last_sequence);
                    } else if (copied) |_| return error.TestUnexpectedResult else |_| {}
                },
                .required => |want| {
                    try std.testing.expectError(error.RecoveryRequired, copied);
                    const got = journal.recovery.required;
                    errdefer std.debug.print("flip {d} length {d}: recovery {any}, streaming {any}\n", .{ flip, length, want, got });
                    try std.testing.expectEqual(want.reason, got.reason);
                    try std.testing.expectEqual(want.offset, got.offset);
                    try std.testing.expectEqual(want.last_sequence, got.last_sequence);
                    try std.testing.expectEqual(want.frame_error, got.frame_error);
                },
            }
        }
    }
    try std.testing.expect(cases > clean.len * 2);
    try journal.file.writePositionalAll(std.testing.io, clean, 0);
    journal.recovery = .clean;
}

test "segmented appends reopen active segment and continue" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const options: Options = .{ .max_payload = 1024, .max_log_bytes = 65536, .segment_bytes = 4096 };
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer journal.close();
    const payload = [_]u8{42} ** 200;
    for (0..100) |_| _ = try journal.append(.transaction, &payload);
    const n = journal.segment;
    try std.testing.expect(n > 2);
    try std.testing.expectEqual(@as(u64, 100), journal.last_sequence);
    const numbers = try segments.list(std.testing.allocator, std.testing.io, journal.dir);
    defer std.testing.allocator.free(numbers);
    try std.testing.expectEqual(@as(usize, n), numbers.len);
    journal.close();
    var reopened = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer reopened.close();
    try std.testing.expect(reopened.recovery == .clean);
    try std.testing.expectEqual(n, reopened.segment);
    try std.testing.expectEqual(@as(u64, 100), reopened.last_sequence);
    try std.testing.expectEqual(@as(u64, 101), try reopened.append(.transaction, &payload));
}

test "null segment limit retains one file for 100 appends" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", .{
        .max_payload = 1024,
        .max_log_bytes = 65536,
    });
    defer journal.close();
    const payload = [_]u8{42} ** 200;
    for (0..100) |_| _ = try journal.append(.transaction, &payload);
    const numbers = try segments.list(std.testing.allocator, std.testing.io, journal.dir);
    defer std.testing.allocator.free(numbers);
    try std.testing.expectEqualSlices(u32, &.{1}, numbers);
    try std.testing.expectEqual(@as(u64, 100), journal.last_sequence);
}

test "missing middle segment refuses open" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const options: Options = .{ .max_payload = 1024, .max_log_bytes = 65536, .segment_bytes = 4096 };
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer journal.close();
    const payload = [_]u8{42} ** 200;
    for (0..31) |_| _ = try journal.append(.transaction, &payload);
    try std.testing.expectEqual(@as(u32, 3), journal.segment);
    try journal.dir.deleteFile(std.testing.io, "journal-000002.log");
    journal.close();
    try std.testing.expectError(error.SegmentGap, Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options));
}

test "group append rolls once and reopens with continuous sequence" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const options: Options = .{ .max_payload = 1024, .max_log_bytes = 8192, .segment_bytes = 4096 };
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer journal.close();
    const payload = [_]u8{7} ** 200;
    for (0..15) |_| _ = try journal.append(.transaction, &payload);
    _ = try journal.appendGroupExpected(&.{
        .{ .sequence = 16, .kind = .transaction, .payload = &payload },
        .{ .sequence = 17, .kind = .transaction, .payload = &payload },
    });
    try std.testing.expectEqual(@as(u32, 2), journal.segment);
    try std.testing.expectEqual(@as(u64, 15), journal.base_sequence);
    journal.close();
    var reopened = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer reopened.close();
    try std.testing.expect(reopened.recovery == .clean);
    try std.testing.expectEqual(@as(u64, 17), reopened.last_sequence);
}

test "three segments replay and copy the logical image with frozen active prefix" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const options: Options = .{ .max_payload = 1024, .max_log_bytes = 65536, .segment_bytes = 4096 };
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer journal.close();
    for (0..31) |i| {
        const payload = [_]u8{@intCast(i)} ** 200;
        _ = try journal.append(.transaction, &payload);
    }
    try std.testing.expectEqual(@as(u32, 3), journal.segment);
    try std.testing.expectError(error.LogLimitExceeded, journal.replayBounded(journal.size));
    try std.testing.expectError(error.LogLimitExceeded, journal.copyValidated(journal.size, journal.file, 0));
    var replay = try journal.replay();
    defer replay.deinit();
    try std.testing.expectEqual(@as(u64, 0), replay.base_sequence);
    try std.testing.expectEqual(@as(u64, 0), replay.base_offset);
    for (0..31) |i| {
        const frame = (try replay.next()).?;
        try std.testing.expectEqual(@as(u64, i + 1), frame.sequence);
        const payload = [_]u8{@intCast(i)} ** 200;
        try std.testing.expectEqualSlices(u8, &payload, frame.payload);
    }
    try std.testing.expectEqual(@as(?codec.Frame, null), try replay.next());
    try tmp.dir.createDir(std.testing.io, "copy", .default_dir);
    const dir = try tmp.dir.openDir(std.testing.io, "copy", .{});
    defer dir.close(std.testing.io);
    const out = try dir.createFile(std.testing.io, file_name, .{ .read = true });
    defer out.close(std.testing.io);
    const copied = try journal.copyValidated(options.max_log_bytes, out, 0);
    try std.testing.expectEqual(replay.bytes.len, copied.journal_bytes);
    const bytes = try readBounded(std.testing.allocator, std.testing.io, out, options.max_log_bytes);
    defer std.testing.allocator.free(bytes);
    try std.testing.expectEqualSlices(u8, replay.bytes, bytes);
    var reopened = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "copy", .{
        .max_payload = 1024,
        .max_log_bytes = 65536,
    });
    defer reopened.close();
    try std.testing.expect(reopened.recovery == .clean);
    try std.testing.expectEqual(journal.last_sequence, reopened.last_sequence);
    var copied_replay = try reopened.replay();
    defer copied_replay.deinit();
    for (0..31) |i| {
        const frame = (try copied_replay.next()).?;
        const payload = [_]u8{@intCast(i)} ** 200;
        try std.testing.expectEqual(@as(u64, i + 1), frame.sequence);
        try std.testing.expectEqualSlices(u8, &payload, frame.payload);
    }
    try std.testing.expectEqual(@as(?codec.Frame, null), try copied_replay.next());
    const frozen = try journal.freezePrefix(options.max_log_bytes);
    const payload = [_]u8{99} ** 200;
    for (0..15) |_| _ = try journal.append(.transaction, &payload);
    try std.testing.expectEqual(@as(u32, 4), journal.segment);
    const frozen_copy = try journal.copyFrozenPrefix(frozen, out, 0);
    try std.testing.expectEqual(copied.journal_bytes, frozen_copy.journal_bytes);
    try std.testing.expectEqualSlices(u8, &copied.checksum, &frozen_copy.checksum);
}

test "middle segment corruption and torn frame require recovery at open" {
    for (0..2) |damage| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const options: Options = .{ .max_payload = 1024, .max_log_bytes = 65536, .segment_bytes = 4096 };
        var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
        defer journal.close();
        const payload = [_]u8{42} ** 200;
        for (0..31) |_| _ = try journal.append(.transaction, &payload);
        try std.testing.expectEqual(@as(u32, 3), journal.segment);
        const middle = try openExisting(journal.dir, std.testing.io, "journal-000002.log");
        defer middle.close(std.testing.io);
        if (damage == 0) {
            var byte: [1]u8 = undefined;
            const offset = file_header_size_v3 + codec.header_size;
            try std.testing.expectEqual(@as(usize, 1), try middle.readPositionalAll(std.testing.io, &byte, offset));
            byte[0] ^= 1;
            try middle.writePositionalAll(std.testing.io, &byte, offset);
        } else {
            try middle.setLength(std.testing.io, (try middle.stat(std.testing.io)).size - 1);
        }
        try middle.sync(std.testing.io);
        journal.close();
        var reopened = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
        defer reopened.close();
        try std.testing.expect(reopened.recovery == .required);
        try std.testing.expectEqual(if (damage == 0) RecoveryReason.invalid_frame else RecoveryReason.incomplete_frame, reopened.recovery.required.reason);
    }
}

test "legacy single file enables rolling on next large append" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer journal.close();
    const payload = [_]u8{42} ** 200;
    for (0..15) |_| _ = try journal.append(.transaction, &payload);
    journal.close();
    var options = test_options;
    options.segment_bytes = 4096;
    var reopened = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer reopened.close();
    try std.testing.expect(reopened.recovery == .clean);
    try std.testing.expectEqual(@as(u32, 1), reopened.segment);
    try std.testing.expectEqual(@as(u64, 16), try reopened.append(.transaction, &payload));
    try std.testing.expectEqual(@as(u32, 2), reopened.segment);
}

test "opt-in torn tail repairs every partial last frame and preserves refusal" {
    var source = std.testing.tmpDir(.{});
    defer source.cleanup();
    var original = try Journal.open(std.testing.allocator, std.testing.io, source.dir, "db", test_options);
    defer original.close();
    for (0..5) |_| _ = try original.append(.transaction, "payload");
    const image = try readBounded(std.testing.allocator, std.testing.io, original.file, test_options.max_log_bytes);
    defer std.testing.allocator.free(image);
    const start = image.len - codec.header_size - "payload".len;
    for (start + 1..image.len) |t| {
        for ([_]TornTail{ .refuse, .repair_unacknowledged }) |mode| {
            var tmp = std.testing.tmpDir(.{});
            defer tmp.cleanup();
            var seed = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
            try seed.file.writePositionalAll(std.testing.io, image, 0);
            try seed.file.setLength(std.testing.io, t);
            try seed.file.sync(std.testing.io);
            seed.close();
            var options = test_options;
            options.torn_tail = mode;
            var reopened = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
            defer reopened.close();
            if (mode == .refuse or t - start < 24) {
                try std.testing.expect(reopened.recovery == .required);
                try std.testing.expect(reopened.torn_tail_repaired == null);
                const actual = try readBounded(std.testing.allocator, std.testing.io, reopened.file, test_options.max_log_bytes);
                defer std.testing.allocator.free(actual);
                try std.testing.expectEqualSlices(u8, image[0..t], actual);
            } else {
                try std.testing.expect(reopened.recovery == .clean);
                try std.testing.expectEqual(@as(u64, 4), reopened.last_sequence);
                try std.testing.expectEqual(@as(u64, start), (try reopened.file.stat(std.testing.io)).size);
                try std.testing.expectEqual(@as(u64, 5), reopened.torn_tail_repaired.?.sequence);
                try std.testing.expectEqual(@as(u64, t - start), reopened.torn_tail_repaired.?.truncated_bytes);
                try std.testing.expectEqual(@as(u64, 5), try reopened.append(.transaction, "retry"));
            }
        }
    }
}

test "opt-in repairs corrupt complete tail but preserves corrupt middle frame" {
    for ([_]usize{ 3, 5 }) |damaged| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        var seed = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
        defer seed.close();
        for (0..5) |_| _ = try seed.append(.transaction, "payload");
        const image = try readBounded(std.testing.allocator, std.testing.io, seed.file, test_options.max_log_bytes);
        defer std.testing.allocator.free(image);
        image[file_header_size + (damaged - 1) * (codec.header_size + 7) + codec.header_size] ^= 1;
        try seed.file.writePositionalAll(std.testing.io, image, 0);
        try seed.file.sync(std.testing.io);
        seed.close();
        var options = test_options;
        options.torn_tail = .repair_unacknowledged;
        var reopened = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
        defer reopened.close();
        if (damaged == 5) {
            try std.testing.expect(reopened.recovery == .clean);
            try std.testing.expectEqual(@as(u64, 4), reopened.last_sequence);
            try std.testing.expectEqual(@as(u64, 5), reopened.torn_tail_repaired.?.sequence);
            try std.testing.expectEqual(@as(u64, image.len - codec.header_size - 7), (try reopened.file.stat(std.testing.io)).size);
            try std.testing.expectEqual(@as(u64, 5), try reopened.append(.transaction, "retry"));
        } else {
            try std.testing.expect(reopened.recovery == .required);
            try std.testing.expect(reopened.torn_tail_repaired == null);
            const actual = try readBounded(std.testing.allocator, std.testing.io, reopened.file, test_options.max_log_bytes);
            defer std.testing.allocator.free(actual);
            try std.testing.expectEqualSlices(u8, image, actual);
        }
    }
}

test "retired prefix reopens retained segments and refuses full replay and copy" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const options: Options = .{ .max_payload = 1024, .max_log_bytes = 65536, .segment_bytes = 4096 };
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer journal.close();
    const payload = [_]u8{42} ** 200;
    for (0..46) |_| _ = try journal.append(.transaction, &payload);
    try std.testing.expectEqual(@as(u32, 4), journal.segment);
    const frozen = try journal.freezePrefix(options.max_log_bytes);
    const last = journal.last_sequence;
    try journal.dir.createDir(std.testing.io, "retired", .default_dir);
    try journal.dir.rename("journal.log", journal.dir, "retired/journal.log", std.testing.io);
    try journal.dir.rename("journal-000002.log", journal.dir, "retired/journal-000002.log", std.testing.io);
    journal.close();
    var reopened = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer reopened.close();
    try std.testing.expect(reopened.recovery == .clean);
    try std.testing.expectEqual(@as(u32, 3), reopened.first_segment);
    try std.testing.expectEqual(@as(u32, 4), reopened.segment);
    try std.testing.expectEqual(last, reopened.last_sequence);
    try std.testing.expectEqual(last + 1, try reopened.append(.transaction, &payload));
    try std.testing.expectError(error.SegmentsRetired, reopened.replayBounded(options.max_log_bytes));
    try std.testing.expectError(error.SegmentsRetired, reopened.copyValidated(options.max_log_bytes, reopened.file, 0));
    try std.testing.expectError(error.SegmentsRetired, reopened.copyFrozenPrefix(frozen, reopened.file, 0));
    const third = try reopened.segmentFile(3);
    defer third.close(std.testing.io);
    var header: [file_header_size_v3]u8 = undefined;
    try std.testing.expectEqual(header.len, try third.readPositionalAll(std.testing.io, &header, 0));
    try std.testing.expectEqualStrings("RURALJNL", header[codec.header_size..][0..8]);
    try std.testing.expectEqual(file_version_compact, std.mem.readInt(u32, header[codec.header_size + 8 ..][0..4], .little));
    try std.testing.expectError(error.UnknownSegment, reopened.segmentFile(2));
    try std.testing.expectError(error.UnknownSegment, reopened.segmentFile(5));
    const active = try reopened.segmentFile(4);
    active.close(std.testing.io);
    // A single retained segment has no predecessor either.
    try reopened.dir.rename("journal-000003.log", reopened.dir, "retired/journal-000003.log", std.testing.io);
    const continued = reopened.last_sequence;
    reopened.close();
    var single = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer single.close();
    try std.testing.expect(single.recovery == .clean);
    try std.testing.expectEqual(@as(u32, 4), single.first_segment);
    try std.testing.expectEqual(continued + 1, try single.append(.transaction, &payload));
}

test "foreign same-shaped middle segment requires recovery" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const options: Options = .{ .max_payload = 1024, .max_log_bytes = 65536, .segment_bytes = 4096 };
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer journal.close();
    var other = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "other", options);
    defer other.close();
    const payload = [_]u8{42} ** 200;
    for (0..31) |_| {
        _ = try journal.append(.transaction, &payload);
        _ = try other.append(.transaction, &payload);
    }
    try std.testing.expectEqual(@as(u32, 3), journal.segment);
    const foreign = try other.segmentFile(2);
    defer foreign.close(std.testing.io);
    const bytes = try readBounded(std.testing.allocator, std.testing.io, foreign, options.max_log_bytes);
    defer std.testing.allocator.free(bytes);
    const middle = try openExisting(journal.dir, std.testing.io, "journal-000002.log");
    defer middle.close(std.testing.io);
    try std.testing.expectEqual((try middle.stat(std.testing.io)).size, bytes.len);
    try middle.writePositionalAll(std.testing.io, bytes, 0);
    try middle.sync(std.testing.io);
    journal.close();
    var reopened = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer reopened.close();
    try std.testing.expect(reopened.recovery == .required);
    try std.testing.expectEqual(RecoveryReason.invalid_header, reopened.recovery.required.reason);
}

test "leftover temporary segment is ignored on open" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const options: Options = .{ .max_payload = 1024, .max_log_bytes = 65536, .segment_bytes = 4096 };
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer journal.close();
    const payload = [_]u8{42} ** 200;
    for (0..16) |_| _ = try journal.append(.transaction, &payload);
    try std.testing.expectEqual(@as(u32, 2), journal.segment);
    const temp = try journal.dir.createFile(std.testing.io, "journal-000003.log.tmp", .{});
    temp.close(std.testing.io);
    journal.close();
    var reopened = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer reopened.close();
    try std.testing.expect(reopened.recovery == .clean);
    try std.testing.expectEqual(@as(u32, 2), reopened.segment);
    const numbers = try segments.list(std.testing.allocator, std.testing.io, reopened.dir);
    defer std.testing.allocator.free(numbers);
    try std.testing.expectEqualSlices(u32, &.{ 1, 2 }, numbers);
}

test "ten byte torn tail cannot be repaired without sequence" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var journal = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", test_options);
    defer journal.close();
    _ = try journal.append(.transaction, "good");
    const start = journal.size;
    _ = try journal.append(.transaction, "torn");
    try journal.file.setLength(std.testing.io, start + 10);
    const before = try readBounded(std.testing.allocator, std.testing.io, journal.file, test_options.max_log_bytes);
    defer std.testing.allocator.free(before);
    journal.close();
    var options = test_options;
    options.torn_tail = .repair_unacknowledged;
    var reopened = try Journal.open(std.testing.allocator, std.testing.io, tmp.dir, "db", options);
    defer reopened.close();
    try std.testing.expect(reopened.recovery == .required);
    try std.testing.expect(reopened.torn_tail_repaired == null);
    const after = try readBounded(std.testing.allocator, std.testing.io, reopened.file, options.max_log_bytes);
    defer std.testing.allocator.free(after);
    try std.testing.expectEqualSlices(u8, before, after);
}
