//! Retained-history checkpoint format, publication, and open-time load/suffix seams.
//! Journal prefix reclamation remains outside this module.
const std = @import("std");
const dto = @import("../engine/checkpoint_image.zig");
const epochs = @import("../engine/receipt_epochs.zig");
const frame = @import("frame.zig");
const journal = @import("journal.zig");
const faultio = @import("grove_fault_io.zig");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const image_version: u16 = 3;
pub const manifest_version: u16 = 2;
pub const current_version: u16 = 1;
pub const image_header_size: usize = 140;
pub const manifest_size: usize = 164;
pub const current_size: usize = 104;
pub const max_image_bytes = dto.default_max_bytes;
pub const Limits = struct {
    max_image_bytes: usize = max_image_bytes,
    max_owned_bytes: usize = dto.default_max_bytes,
    max_branches: usize,
    max_receipts: usize,
    max_records_per_branch: usize,
    max_key_bytes: usize,
    max_value_bytes: usize,
    max_total_records: usize = dto.max_total_records,
    max_suffix_bytes: usize,
    max_frame_payload: usize,
};
pub const Identity = struct {
    segment: u32 = 1,
    store_id: [16]u8,
    generation: u64,
    sequence: u64,
    journal_offset: u64,
    prefix_sha256: [32]u8,
};
pub const Manifest = struct { identity: Identity, image_length: u64, image_sha256: [32]u8 };
pub const Current = struct { store_id: [16]u8, generation: u64, manifest_sha256: [32]u8 };
pub const DecodedImage = struct {
    owned: dto.Owned,
    identity: Identity,
    pub fn deinit(self: *DecodedImage) void {
        self.owned.deinit();
    }
};

fn hash(bytes: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    Sha256.hash(bytes, &out, .{});
    return out;
}
fn write(comptime T: type, bytes: []u8, at: *usize, value: T) void {
    std.mem.writeInt(T, bytes[at.*..][0..@sizeOf(T)], value, .little);
    at.* += @sizeOf(T);
}
fn take(bytes: []const u8, at: *usize, count: usize) ![]const u8 {
    const end = std.math.add(usize, at.*, count) catch return error.InvalidLength;
    if (end > bytes.len) return error.TruncatedCheckpoint;
    defer at.* = end;
    return bytes[at.*..end];
}
fn read(comptime T: type, bytes: []const u8, at: *usize) !T {
    const part = try take(bytes, at, @sizeOf(T));
    return std.mem.readInt(T, part[0..@sizeOf(T)], .little);
}
fn grow(total: *usize, amount: usize, maximum: usize) !void {
    total.* = std.math.add(usize, total.*, amount) catch return error.ImageLimitExceeded;
    if (total.* > maximum) return error.ImageLimitExceeded;
}
fn counts(image: *const dto.Image, limits: Limits) !usize {
    if (image.branches.len > limits.max_branches or image.receipts.len > limits.max_receipts + 3 or
        image.branches.len > std.math.maxInt(u32) or image.receipts.len > std.math.maxInt(u32) or
        image.receipt_sequence_floor == 0 or image.receipt_sequence_floor - 1 > image.sequence or
        image.receipts.len != image.sequence - (image.receipt_sequence_floor - 1) or image.context.authorization_epoch == 0 or
        image.context.catalog_version == 0) return error.InvalidImage;
    epochs.validate(image.receipt_epochs) catch return error.InvalidImage;
    var total: usize = image_header_size + 161;
    if (total > limits.max_image_bytes) return error.ImageLimitExceeded;
    var logical_bytes: usize = 0;
    try grow(&logical_bytes, image.branches.len *| @sizeOf(dto.Branch), limits.max_owned_bytes);
    try grow(&logical_bytes, image.receipts.len *| @sizeOf(dto.Receipt), limits.max_owned_bytes);
    var records: usize = 0;
    var prev_branch: u64 = 0;
    for (image.branches) |branch| {
        if (branch.id == 0 or branch.id <= prev_branch or branch.records.len > limits.max_records_per_branch or
            branch.records.len > std.math.maxInt(u32) or (branch.deleted and branch.records.len != 0)) return error.InvalidImage;
        prev_branch = branch.id;
        records = std.math.add(usize, records, branch.records.len) catch return error.ImageLimitExceeded;
        if (records > limits.max_total_records) return error.ImageLimitExceeded;
        try grow(&total, 45, limits.max_image_bytes);
        try grow(&logical_bytes, branch.records.len *| @sizeOf(dto.Entry), limits.max_owned_bytes);
        var prev_key: ?[]const u8 = null;
        for (branch.records) |entry| {
            if (entry.key.len > limits.max_key_bytes or entry.value.len > limits.max_value_bytes or
                entry.key.len > std.math.maxInt(u32) or entry.value.len > std.math.maxInt(u32) or
                (prev_key != null and std.mem.order(u8, prev_key.?, entry.key) != .lt)) return error.InvalidImage;
            prev_key = entry.key;
            try grow(&total, 8, limits.max_image_bytes);
            try grow(&total, entry.key.len, limits.max_image_bytes);
            try grow(&total, entry.value.len, limits.max_image_bytes);
            try grow(&logical_bytes, entry.key.len, limits.max_owned_bytes);
            try grow(&logical_bytes, entry.value.len, limits.max_owned_bytes);
        }
    }
    var sequence: u64 = image.receipt_sequence_floor - 1;
    var previous_epoch: u64 = image.receipt_epochs.floor;
    for (image.receipts) |receipt| {
        sequence = std.math.add(u64, sequence, 1) catch return error.InvalidImage;
        if (receipt.receipt_epoch < previous_epoch or receipt.receipt_epoch > image.receipt_epochs.active) return error.InvalidImage;
        previous_epoch = receipt.receipt_epoch;
        if (receipt.sequence != sequence or (if (receipt.kind == .advance_versions or receipt.kind == .rotate_receipts)
            receipt.branch_id != 0 or receipt.head != 0
        else
            receipt.branch_id == 0 or receipt.head != receipt.sequence)) return error.InvalidImage;
        try grow(&total, 114, limits.max_image_bytes);
    }
    return total;
}

/// Exact format1 bytes. The caller's trusted boundary supplies prefix digest and identity.
pub fn encodeImage(allocator: Allocator, image: *const dto.Image, identity: Identity, limits: Limits) ![]u8 {
    if (identity.segment == 0 or identity.generation == 0 or identity.sequence != image.sequence or
        identity.journal_offset < journal.file_header_size) return error.InvalidIdentity;
    const length = try counts(image, limits);
    const bytes = try allocator.alloc(u8, length);
    errdefer allocator.free(bytes);
    @memset(bytes, 0);
    @memcpy(bytes[0..8], "RURALCP2");
    var at: usize = 8;
    write(u16, bytes, &at, image_version);
    write(u16, bytes, &at, image_header_size);
    write(u32, bytes, &at, 0);
    @memcpy(bytes[at..][0..16], &identity.store_id);
    at += 16;
    write(u64, bytes, &at, identity.generation);
    write(u64, bytes, &at, identity.sequence);
    write(u64, bytes, &at, identity.journal_offset);
    write(u32, bytes, &at, @intCast(image.branches.len));
    write(u32, bytes, &at, @intCast(image.receipts.len));
    write(u64, bytes, &at, length - image_header_size);
    @memcpy(bytes[at..][0..32], &identity.prefix_sha256);
    at += 64;
    write(u32, bytes, &at, identity.segment);
    write(u64, bytes, &at, image.context.authorization_epoch);
    write(u64, bytes, &at, image.context.catalog_version);
    write(u64, bytes, &at, image.receipt_epochs.active);
    write(u64, bytes, &at, image.receipt_epochs.floor);
    write(u64, bytes, &at, image.receipt_sequence_floor);
    write(u64, bytes, &at, image.receipt_epochs.max_sealed);
    bytes[at] = @intFromBool(image.profile_anchor != null);
    at += 1;
    if (image.profile_anchor) |anchor| @memcpy(bytes[at..][0..112], &anchor);
    at += 112;
    for (image.branches) |branch| {
        write(u64, bytes, &at, branch.id);
        write(u64, bytes, &at, branch.parent_id orelse 0);
        write(u64, bytes, &at, branch.base_head);
        write(u64, bytes, &at, branch.created_sequence);
        write(u64, bytes, &at, branch.head);
        bytes[at] = @intFromBool(branch.deleted);
        at += 1;
        write(u32, bytes, &at, @intCast(branch.records.len));
        for (branch.records) |entry| {
            write(u32, bytes, &at, @intCast(entry.key.len));
            write(u32, bytes, &at, @intCast(entry.value.len));
            @memcpy(bytes[at..][0..entry.key.len], entry.key);
            at += entry.key.len;
            @memcpy(bytes[at..][0..entry.value.len], entry.value);
            at += entry.value.len;
        }
    }
    for (image.receipts) |receipt| {
        write(u64, bytes, &at, receipt.receipt_epoch);
        write(u64, bytes, &at, receipt.sequence);
        write(u64, bytes, &at, receipt.branch_id);
        write(u64, bytes, &at, receipt.head);
        bytes[at] = @intFromEnum(receipt.kind);
        at += 1;
        @memcpy(bytes[at..][0..16], &receipt.request_id);
        at += 16;
        @memcpy(bytes[at..][0..32], &receipt.request_hash);
        at += 32;
        bytes[at] = @intFromBool(receipt.logical_request_hash != null);
        at += 1;
        if (receipt.logical_request_hash) |logical| @memcpy(bytes[at..][0..32], &logical);
        at += 32;
    }
    std.debug.assert(at == length);
    const digest = hash(bytes);
    @memcpy(bytes[104..136], &digest);
    return bytes;
}

const ImageHeader = struct {
    size: usize,
    identity: Identity,
    branch_count: usize,
    receipt_count: usize,
    digest: [32]u8,
    logical_bytes: usize,
};

fn decodeImageHeader(bytes: []const u8, length: usize, limits: Limits) !ImageHeader {
    if (length > limits.max_image_bytes) return error.ImageLimitExceeded;
    if (length < 136) return error.TruncatedCheckpoint;
    if (!std.mem.eql(u8, bytes[0..8], "RURALCP2")) return error.InvalidCheckpoint;
    var at: usize = 8;
    const version = try read(u16, bytes, &at);
    const header_size: usize = switch (version) {
        2 => 136,
        image_version => image_header_size,
        else => return error.UnsupportedCheckpoint,
    };
    if (length < header_size) return error.TruncatedCheckpoint;
    const declared_size = try read(u16, bytes, &at);
    if (declared_size != header_size) {
        if (declared_size == 136 or declared_size == image_header_size) return error.UnsupportedCheckpoint;
        return error.InvalidCheckpoint;
    }
    if (try read(u32, bytes, &at) != 0) return error.InvalidCheckpoint;
    const store_id = (try take(bytes, &at, 16))[0..16].*;
    const generation = try read(u64, bytes, &at);
    const sequence = try read(u64, bytes, &at);
    const journal_offset = try read(u64, bytes, &at);
    const branch_count: usize = @intCast(try read(u32, bytes, &at));
    const receipt_count: usize = @intCast(try read(u32, bytes, &at));
    const payload_length = try read(u64, bytes, &at);
    const prefix_sha256 = (try take(bytes, &at, 32))[0..32].*;
    const digest = (try take(bytes, &at, 32))[0..32].*;
    const segment = if (version == image_version) try read(u32, bytes, &at) else 1;
    if (segment == 0 or generation == 0 or journal_offset < journal.file_header_size or payload_length != length - header_size or
        branch_count > limits.max_branches or receipt_count > limits.max_receipts + 3) return error.InvalidCheckpoint;
    const minimum = std.math.add(usize, 161, std.math.add(usize, branch_count *| 45, receipt_count *| 114) catch return error.InvalidLength) catch return error.InvalidLength;
    if (minimum > length - header_size) return error.InvalidLength;
    // Charge both fixed DTO arrays before the arena can allocate either one.
    var logical_bytes: usize = 0;
    const branch_bytes = std.math.mul(usize, branch_count, @sizeOf(dto.Branch)) catch return error.ImageLimitExceeded;
    const receipt_bytes = std.math.mul(usize, receipt_count, @sizeOf(dto.Receipt)) catch return error.ImageLimitExceeded;
    try grow(&logical_bytes, branch_bytes, limits.max_owned_bytes);
    try grow(&logical_bytes, receipt_bytes, limits.max_owned_bytes);
    return .{
        .size = header_size,
        .identity = .{ .segment = segment, .store_id = store_id, .generation = generation, .sequence = sequence, .journal_offset = journal_offset, .prefix_sha256 = prefix_sha256 },
        .branch_count = branch_count,
        .receipt_count = receipt_count,
        .digest = digest,
        .logical_bytes = logical_bytes,
    };
}

const MemoryImageCursor = struct {
    bytes: []const u8,
    at: usize = image_header_size,
    fn integer(self: *MemoryImageCursor, comptime T: type) !T {
        return read(T, self.bytes, &self.at);
    }
    fn fixed(self: *MemoryImageCursor, comptime N: usize) ![N]u8 {
        return (try take(self.bytes, &self.at, N))[0..N].*;
    }
    fn copy(self: *MemoryImageCursor, allocator: Allocator, length: usize) ![]u8 {
        return allocator.dupe(u8, try take(self.bytes, &self.at, length));
    }
    fn remaining(self: *const MemoryImageCursor) usize {
        return self.bytes.len - self.at;
    }
};

// Both input forms share every DTO/count/order/receipt decision below.
fn decodeImageBody(allocator: Allocator, source: anytype, header: ImageHeader, limits: Limits) !DecodedImage {
    const sequence = header.identity.sequence;
    const branch_count = header.branch_count;
    const receipt_count = header.receipt_count;
    var logical_bytes = header.logical_bytes;
    var owned = dto.Owned.init(allocator);
    errdefer owned.deinit();
    const a = owned.arena.allocator();
    const authorization_epoch = try source.integer(u64);
    const catalog_version = try source.integer(u64);
    if (authorization_epoch == 0 or catalog_version == 0) return error.InvalidCheckpoint;
    const active = try source.integer(u64);
    const epoch_floor = try source.integer(u64);
    const sequence_floor = try source.integer(u64);
    const max_sealed = try source.integer(u64);
    const anchor_flag = try source.integer(u8);
    const anchor_bytes = try source.fixed(112);
    if (anchor_flag > 1 or (anchor_flag == 0 and !std.mem.allEqual(u8, &anchor_bytes, 0))) return error.InvalidCheckpoint;
    const profile_anchor: ?[112]u8 = if (anchor_flag == 1) anchor_bytes else null;
    if (max_sealed > 2 or sequence_floor == 0 or sequence_floor - 1 > header.identity.sequence or
        header.identity.sequence - (sequence_floor - 1) != receipt_count) return error.InvalidCheckpoint;
    const receipt_epochs: epochs.State = .{ .active = active, .floor = epoch_floor, .max_sealed = @intCast(max_sealed) };
    epochs.validate(receipt_epochs) catch return error.InvalidCheckpoint;
    const branches = try a.alloc(dto.Branch, branch_count);
    var total_records: usize = 0;
    for (branches, 0..) |*branch, i| {
        const id = try source.integer(u64);
        const parent = try source.integer(u64);
        const base_head = try source.integer(u64);
        const created_sequence = try source.integer(u64);
        const head = try source.integer(u64);
        const deleted = (try source.fixed(1))[0];
        const record_count: usize = @intCast(try source.integer(u32));
        if (id == 0 or (i > 0 and id <= branches[i - 1].id) or deleted > 1 or
            (deleted == 1 and record_count != 0) or record_count > limits.max_records_per_branch) return error.InvalidCheckpoint;
        if (record_count > source.remaining() / 8) return error.InvalidLength;
        total_records = std.math.add(usize, total_records, record_count) catch return error.ImageLimitExceeded;
        if (total_records > limits.max_total_records) return error.ImageLimitExceeded;
        try grow(&logical_bytes, record_count *| @sizeOf(dto.Entry), limits.max_owned_bytes);
        const entries = try a.alloc(dto.Entry, record_count);
        for (entries, 0..) |*entry, j| {
            const key_length: usize = @intCast(try source.integer(u32));
            const value_length: usize = @intCast(try source.integer(u32));
            if (key_length > limits.max_key_bytes or value_length > limits.max_value_bytes) return error.ImageLimitExceeded;
            try grow(&logical_bytes, key_length, limits.max_owned_bytes);
            try grow(&logical_bytes, value_length, limits.max_owned_bytes);
            const key = try source.copy(a, key_length);
            const value = try source.copy(a, value_length);
            if (j > 0 and std.mem.order(u8, entries[j - 1].key, key) != .lt) return error.InvalidCheckpoint;
            entry.* = .{ .key = key, .value = value };
        }
        branch.* = .{ .id = id, .parent_id = if (parent == 0) null else parent, .base_head = base_head, .created_sequence = created_sequence, .head = head, .deleted = deleted == 1, .records = entries };
    }
    const receipts = try a.alloc(dto.Receipt, receipt_count);
    var previous_epoch = epoch_floor;
    for (receipts, 0..) |*receipt, i| {
        const receipt_epoch = try source.integer(u64);
        if (receipt_epoch < previous_epoch or receipt_epoch > active) return error.InvalidCheckpoint;
        previous_epoch = receipt_epoch;
        const receipt_sequence = try source.integer(u64);
        const branch_id = try source.integer(u64);
        const head = try source.integer(u64);
        const kind_byte = (try source.fixed(1))[0];
        const request_id = try source.fixed(16);
        const request_hash = try source.fixed(32);
        const present = (try source.fixed(1))[0];
        const logical = try source.fixed(32);
        if (receipt_sequence != sequence_floor + i or present > 1 or
            (present == 0 and !std.mem.eql(u8, &logical, &([_]u8{0} ** 32)))) return error.InvalidCheckpoint;
        const kind: dto.Kind = switch (kind_byte) {
            1 => .batch,
            2 => .fork,
            3 => .drop,
            4 => .advance_versions,
            5 => .rotate_receipts,
            6 => .complete_profile,
            else => return error.InvalidCheckpoint,
        };
        if (if (kind == .advance_versions or kind == .rotate_receipts) branch_id != 0 or head != 0 else branch_id == 0 or head != receipt_sequence) return error.InvalidCheckpoint;
        receipt.* = .{ .receipt_epoch = receipt_epoch, .sequence = receipt_sequence, .branch_id = branch_id, .head = head, .kind = kind, .request_id = request_id, .request_hash = request_hash, .logical_request_hash = if (present == 1) logical else null };
    }
    if (source.remaining() != 0) return error.InvalidLength;
    owned.image = .{ .profile_anchor = profile_anchor, .sequence = sequence, .receipt_epochs = receipt_epochs, .receipt_sequence_floor = sequence_floor, .context = .{ .authorization_epoch = authorization_epoch, .catalog_version = catalog_version }, .branches = branches, .receipts = receipts };
    return .{ .owned = owned, .identity = header.identity };
}

pub fn decodeImage(allocator: Allocator, bytes: []const u8, limits: Limits) !DecodedImage {
    const header = try decodeImageHeader(bytes, bytes.len, limits);
    var hasher = Sha256.init(.{});
    hasher.update(bytes[0..104]);
    hasher.update(&([_]u8{0} ** 32));
    hasher.update(bytes[136..]);
    if (!std.mem.eql(u8, &hasher.finalResult(), &header.digest)) return error.ChecksumMismatch;
    var cursor: MemoryImageCursor = .{ .bytes = bytes, .at = header.size };
    return decodeImageBody(allocator, &cursor, header, limits);
}

const FileImageCursor = struct {
    io: Io,
    file: Io.File,
    position: u64 = image_header_size,
    length: u64,
    scratch: *[4096]u8,
    serialized: Sha256,
    content: Sha256,

    fn consume(self: *FileImageCursor, destination: []u8) !void {
        if (destination.len > self.remaining()) return error.TruncatedCheckpoint;
        var at: usize = 0;
        while (at < destination.len) {
            const want = @min(destination.len - at, self.scratch.len);
            const part = self.scratch[0..want];
            if (try self.file.readPositionalAll(self.io, part, self.position) != want) return error.FileChangedDuringRead;
            self.serialized.update(part);
            self.content.update(part);
            @memcpy(destination[at..][0..want], part);
            self.position += want;
            at += want;
        }
    }
    fn integer(self: *FileImageCursor, comptime T: type) !T {
        var bytes: [@sizeOf(T)]u8 = undefined;
        try self.consume(&bytes);
        return std.mem.readInt(T, &bytes, .little);
    }
    fn fixed(self: *FileImageCursor, comptime N: usize) ![N]u8 {
        var bytes: [N]u8 = undefined;
        try self.consume(&bytes);
        return bytes;
    }
    fn copy(self: *FileImageCursor, allocator: Allocator, length: usize) ![]u8 {
        if (length > self.remaining()) return error.TruncatedCheckpoint;
        const bytes = try allocator.alloc(u8, length);
        try self.consume(bytes);
        return bytes;
    }
    fn remaining(self: *const FileImageCursor) usize {
        // Admission checked that the entire length fits usize.
        return @intCast(self.length - self.position);
    }
};

fn checkImageStat(before: Io.File.Stat, after: Io.File.Stat) !void {
    if (after.kind != .file or after.nlink != 1 or after.permissions.toMode() & 0o077 != 0 or
        after.size != before.size or after.mtime.nanoseconds != before.mtime.nanoseconds or
        after.ctime.nanoseconds != before.ctime.nanoseconds) return error.FileChangedDuringRead;
}

/// The caller owns file; the returned DTO owns every array, key and value.
/// A second digest pass binds the bytes consumed by the shared body decoder.
pub fn decodeImageFile(allocator: Allocator, io: Io, file: Io.File, expected_manifest: Manifest, limits: Limits) !DecodedImage {
    const before = try file.stat(io);
    if (before.kind != .file or before.nlink != 1 or before.permissions.toMode() & 0o077 != 0) return error.UnsafeCheckpointFile;
    if (before.size > limits.max_image_bytes) return error.ImageLimitExceeded;
    if (before.size != expected_manifest.image_length) return error.ChecksumMismatch;
    const length = std.math.cast(usize, before.size) orelse return error.ImageLimitExceeded;
    if (length < 136) return error.TruncatedCheckpoint;
    var scratch: [4096]u8 = undefined;
    var header_bytes: [image_header_size]u8 = undefined;
    var serialized = Sha256.init(.{});
    var content = Sha256.init(.{});
    var position: u64 = 0;
    while (position < before.size) {
        const want: usize = @intCast(@min(before.size - position, scratch.len));
        const part = scratch[0..want];
        if (try file.readPositionalAll(io, part, position) != want) return error.FileChangedDuringRead;
        serialized.update(part);
        if (position == 0) {
            @memcpy(header_bytes[0..@min(image_header_size, part.len)], part[0..@min(image_header_size, part.len)]);
            content.update(part[0..104]);
            content.update(&([_]u8{0} ** 32));
            content.update(part[136..]);
        } else content.update(part);
        position += want;
    }
    try checkImageStat(before, try file.stat(io));
    if (!std.mem.eql(u8, &serialized.finalResult(), &expected_manifest.image_sha256)) return error.ChecksumMismatch;
    const header = try decodeImageHeader(&header_bytes, length, limits);
    if (!std.mem.eql(u8, &content.finalResult(), &header.digest)) return error.ChecksumMismatch;
    var cursor: FileImageCursor = .{
        .io = io,
        .file = file,
        .length = before.size,
        .scratch = &scratch,
        .position = header.size,
        .serialized = Sha256.init(.{}),
        .content = Sha256.init(.{}),
    };
    cursor.serialized.update(header_bytes[0..header.size]);
    cursor.content.update(header_bytes[0..104]);
    cursor.content.update(&([_]u8{0} ** 32));
    cursor.content.update(header_bytes[136..header.size]);
    var image = try decodeImageBody(allocator, &cursor, header, limits);
    errdefer image.deinit();
    var extra: [1]u8 = undefined;
    if (try file.readPositionalAll(io, &extra, before.size) != 0) return error.FileChangedDuringRead;
    try checkImageStat(before, try file.stat(io));
    if (!std.mem.eql(u8, &cursor.serialized.finalResult(), &expected_manifest.image_sha256) or
        !std.mem.eql(u8, &cursor.content.finalResult(), &header.digest)) return error.ChecksumMismatch;
    if (!std.meta.eql(image.identity, expected_manifest.identity)) return error.IdentityMismatch;
    return image;
}

pub fn encodeManifest(manifest: Manifest) [manifest_size]u8 {
    var bytes = [_]u8{0} ** manifest_size;
    @memcpy(bytes[0..8], "RURALMF1");
    var at: usize = 8;
    write(u16, &bytes, &at, manifest_version);
    write(u16, &bytes, &at, manifest_size);
    write(u32, &bytes, &at, 0);
    @memcpy(bytes[at..][0..16], &manifest.identity.store_id);
    at += 16;
    write(u64, &bytes, &at, manifest.identity.generation);
    write(u64, &bytes, &at, manifest.identity.sequence);
    write(u64, &bytes, &at, manifest.identity.journal_offset);
    write(u64, &bytes, &at, manifest.image_length);
    @memcpy(bytes[at..][0..32], &manifest.image_sha256);
    at += 32;
    @memcpy(bytes[at..][0..32], &manifest.identity.prefix_sha256);
    at += 32;
    at = 160;
    write(u32, &bytes, &at, manifest.identity.segment);
    var hasher = Sha256.init(.{});
    hasher.update(bytes[0..128]);
    hasher.update(bytes[160..]);
    @memcpy(bytes[128..160], &hasher.finalResult());
    return bytes;
}
pub fn decodeManifest(bytes: []const u8) !Manifest {
    if ((bytes.len != 160 and bytes.len != manifest_size) or !std.mem.eql(u8, bytes[0..8], "RURALMF1")) return error.InvalidManifest;
    var hasher = Sha256.init(.{});
    hasher.update(bytes[0..128]);
    hasher.update(bytes[160..]);
    if (!std.mem.eql(u8, bytes[128..160], &hasher.finalResult())) return error.ChecksumMismatch;
    var at: usize = 8;
    const version = try read(u16, bytes, &at);
    const size: usize = switch (version) {
        1 => 160,
        manifest_version => manifest_size,
        else => return error.UnsupportedManifest,
    };
    if (bytes.len != size) return error.UnsupportedManifest;
    if (try read(u16, bytes, &at) != size or try read(u32, bytes, &at) != 0) return error.InvalidManifest;
    const store_id = (try take(bytes, &at, 16))[0..16].*;
    const generation = try read(u64, bytes, &at);
    const sequence = try read(u64, bytes, &at);
    const journal_offset = try read(u64, bytes, &at);
    const image_length = try read(u64, bytes, &at);
    const image_sha256 = (try take(bytes, &at, 32))[0..32].*;
    const prefix_sha256 = (try take(bytes, &at, 32))[0..32].*;
    at = 160;
    const segment = if (version == manifest_version) try read(u32, bytes, &at) else 1;
    if (segment == 0 or generation == 0 or journal_offset < journal.file_header_size or image_length < 136) return error.InvalidManifest;
    return .{ .identity = .{ .segment = segment, .store_id = store_id, .generation = generation, .sequence = sequence, .journal_offset = journal_offset, .prefix_sha256 = prefix_sha256 }, .image_length = image_length, .image_sha256 = image_sha256 };
}
pub fn encodeCurrent(current: Current) [current_size]u8 {
    var bytes = [_]u8{0} ** current_size;
    @memcpy(bytes[0..8], "RURALCU1");
    var at: usize = 8;
    write(u16, &bytes, &at, current_version);
    write(u16, &bytes, &at, current_size);
    write(u32, &bytes, &at, 0);
    @memcpy(bytes[at..][0..16], &current.store_id);
    at += 16;
    write(u64, &bytes, &at, current.generation);
    @memcpy(bytes[at..][0..32], &current.manifest_sha256);
    const digest = hash(bytes[0..72]);
    @memcpy(bytes[72..], &digest);
    return bytes;
}
pub fn decodeCurrent(bytes: []const u8) !Current {
    if (bytes.len != current_size or !std.mem.eql(u8, bytes[0..8], "RURALCU1")) return error.InvalidCurrent;
    if (!std.mem.eql(u8, bytes[72..], &hash(bytes[0..72]))) return error.ChecksumMismatch;
    var at: usize = 8;
    if (try read(u16, bytes, &at) != current_version) return error.UnsupportedCurrent;
    if (try read(u16, bytes, &at) != current_size or try read(u32, bytes, &at) != 0) return error.InvalidCurrent;
    const store_id = (try take(bytes, &at, 16))[0..16].*;
    const generation = try read(u64, bytes, &at);
    const manifest_sha256 = (try take(bytes, &at, 32))[0..32].*;
    if (generation == 0) return error.InvalidCurrent;
    return .{ .store_id = store_id, .generation = generation, .manifest_sha256 = manifest_sha256 };
}

/// Returns null only when CURRENT is absent. A present but corrupt CURRENT fails closed.
pub fn tryReadCurrent(allocator: Allocator, io: Io, dir: Io.Dir) !?Current {
    const bytes = readExact(allocator, io, dir, "CURRENT", current_size) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer allocator.free(bytes);
    return try decodeCurrent(bytes);
}

/// SHA-256 of the exact journal prefix `[0, length)`. Append-only suffixes past
/// `length` are ignored. Used for publication identity, not authentication.
pub fn hashFilePrefix(io: Io, file: Io.File, length: u64) ![32]u8 {
    var hasher = Sha256.init(.{});
    var buffer: [64 * 1024]u8 = undefined;
    var at: u64 = 0;
    while (at < length) {
        const want: usize = @intCast(@min(buffer.len, length - at));
        if (try file.readPositionalAll(io, buffer[0..want], at) != want) return error.JournalChangedDuringRead;
        hasher.update(buffer[0..want]);
        at += want;
    }
    return hasher.finalResult();
}

pub fn generationName(comptime prefix: []const u8, generation: u64) [prefix.len + 16 + 4]u8 {
    var output: [prefix.len + 16 + 4]u8 = undefined;
    @memcpy(output[0..prefix.len], prefix);
    const digits = "0123456789abcdef";
    for (0..16) |i| output[prefix.len + i] = digits[@as(usize, @intCast((generation >> @as(u6, @intCast((15 - i) * 4))) & 15))];
    @memcpy(output[prefix.len + 16 ..], ".bin");
    return output;
}
fn syncDirectory(dir: Io.Dir, io: Io) !void {
    const descriptor = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer descriptor.close(io);
    try descriptor.sync(io);
}
/// `syncDirectory` behind the R-12 fault seam. Only `sync_failure` is a valid
/// injected action; it returns the native InputOutput error without syncing.
fn syncDirectoryFault(dir: Io.Dir, io: Io, fault: faultio.Link, point: faultio.Point) !void {
    switch (faultio.visit(fault, point)) {
        .proceed => return syncDirectory(dir, io),
        .sync_failure => return error.InputOutput,
        else => @panic("invalid checkpoint sync action"),
    }
}
/// CP-TEMP-CLEANUP: every checkpoint temporary name starts with this prefix.
pub const temp_prefix = ".rural-cp-";
/// Bound on fresh-name attempts per temporary (one per leftover with the same
/// nonce, generation and kind). Exhaustion fails closed before that file's rename.
pub const max_temp_attempts: u32 = 1024;
pub const TempName = struct {
    buffer: [96]u8 = undefined,
    len: usize = 0,
    pub fn slice(self: *const TempName) []const u8 {
        return self.buffer[0..self.len];
    }
};

/// Always-on nonce-collision fix (CP-TEMP-CLEANUP).
/// Creates `.rural-cp-<nonce>-<generation:016x>-<attempt>-<kind>` exclusively,
/// skipping every name that already exists. A leftover from a crashed or failed
/// publish (same periodic nonce after a restart, same generation) is never
/// reused, opened, truncated or deleted here, so it cannot fail a later publish.
/// Writes and syncs `bytes`. No allocation.
pub fn writeFreshTemp(io: Io, dir: Io.Dir, out: *TempName, nonce: []const u8, generation: u64, kind: []const u8, bytes: []const u8) !void {
    var attempt: u32 = 0;
    while (attempt < max_temp_attempts) : (attempt += 1) {
        const name = try std.fmt.bufPrint(&out.buffer, temp_prefix ++ "{s}-{x:0>16}-{d}-{s}", .{ nonce, generation, attempt, kind });
        out.len = name.len;
        const file = dir.createFile(io, name, .{ .read = true, .truncate = false, .exclusive = true, .permissions = .fromMode(0o600) }) catch |err| switch (err) {
            error.PathAlreadyExists => continue,
            else => return err,
        };
        defer file.close(io);
        try file.writePositionalAll(io, bytes, 0);
        try file.sync(io);
        return;
    }
    return error.CheckpointTempNamesExhausted;
}
/// Single caller owns the trusted directory and supplies an exclusive temporary nonce.
/// Any failure once CURRENT replacement begins has an unknown publication outcome.
pub fn publish(allocator: Allocator, io: Io, dir: Io.Dir, image: []const u8, identity: Identity, nonce: []const u8, limits: Limits) !Manifest {
    var intended: ?Current = null;
    return publishReporting(allocator, io, dir, image, identity, nonce, limits, &intended);
}
/// As `publish`. `intended` is null until the exact CURRENT this call installs
/// is fully written; it is set immediately before replacement, so a non-null
/// value accompanies only success or CheckpointPublicationUnknown (and later
/// obsolete-generation cleanup errors). It never grants success by itself.
/// error.CheckpointCleanupNotDurable: `intended` is durable and selected; the
/// deletion of older generations was not made durable (see the cleanup site).
pub fn publishReporting(allocator: Allocator, io: Io, dir: Io.Dir, image: []const u8, identity: Identity, nonce: []const u8, limits: Limits, intended: *?Current) !Manifest {
    return publishReportingFault(allocator, io, dir, image, identity, nonce, limits, intended, faultio.none);
}
/// As `publishReporting`, with the R-12 fault seam (`faultio.none` outside tests;
/// zero size in release builds). Only the obsolete-generation directory sync
/// visits it (Point.directory_sync).
pub fn publishReportingFault(allocator: Allocator, io: Io, dir: Io.Dir, image: []const u8, identity: Identity, nonce: []const u8, limits: Limits, intended: *?Current, fault: faultio.Link) !Manifest {
    intended.* = null;
    if (nonce.len == 0 or nonce.len > 32) return error.InvalidNonce;
    for (nonce) |c| if (!std.ascii.isAlphanumeric(c)) return error.InvalidNonce;
    if (image.len > limits.max_image_bytes) return error.ImageLimitExceeded;
    const previous_bytes = readExact(allocator, io, dir, "CURRENT", current_size) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    if (previous_bytes) |previous| {
        defer allocator.free(previous);
        const selected = try decodeCurrent(previous);
        if (!std.mem.eql(u8, &selected.store_id, &identity.store_id)) return error.StoreMismatch;
        if (identity.generation <= selected.generation) return error.GenerationNotIncreasing;
        var predecessor = try load(allocator, io, dir, identity.store_id, limits);
        predecessor.deinit();
    } else if (identity.generation != 1) return error.GenerationRequiresCurrent;
    var decoded = try decodeImage(allocator, image, limits);
    defer decoded.deinit();
    if (!std.meta.eql(decoded.identity, identity)) return error.InvalidIdentity;
    const manifest: Manifest = .{ .identity = identity, .image_length = image.len, .image_sha256 = hash(image) };
    const manifest_bytes = encodeManifest(manifest);
    const current_value: Current = .{ .store_id = identity.store_id, .generation = identity.generation, .manifest_sha256 = hash(&manifest_bytes) };
    const current_bytes = encodeCurrent(current_value);
    const image_name = generationName("checkpoint-", identity.generation);
    const manifest_name = generationName("manifest-", identity.generation);
    var temp: TempName = .{};
    try writeFreshTemp(io, dir, &temp, nonce, identity.generation, "image", image);
    // This generation is newer than CURRENT and therefore unselected. Replace
    // orphan generation files left by an interrupted attempt; never replace a
    // selected generation. The exclusive publisher owns this directory.
    try Io.Dir.rename(dir, temp.slice(), dir, &image_name, io);
    try syncDirectory(dir, io);
    try writeFreshTemp(io, dir, &temp, nonce, identity.generation, "manifest", &manifest_bytes);
    try Io.Dir.rename(dir, temp.slice(), dir, &manifest_name, io);
    try syncDirectory(dir, io);
    try writeFreshTemp(io, dir, &temp, nonce, identity.generation, "current", &current_bytes);
    intended.* = current_value;
    Io.Dir.rename(dir, temp.slice(), dir, "CURRENT", io) catch return error.CheckpointPublicationUnknown;
    syncDirectory(dir, io) catch return error.CheckpointPublicationUnknown;
    // CURRENT is durable: keep this generation and the previous one; delete older.
    if (identity.generation > 2) {
        var obsolete: u64 = 1;
        while (obsolete + 1 < identity.generation) : (obsolete += 1) {
            const old_image = generationName("checkpoint-", obsolete);
            const old_manifest = generationName("manifest-", obsolete);
            dir.deleteFile(io, &old_image) catch |err| switch (err) {
                error.FileNotFound => {},
                else => return err,
            };
            dir.deleteFile(io, &old_manifest) catch |err| switch (err) {
                error.FileNotFound => {},
                else => return err,
            };
        }
        // Sync failure here: CURRENT and this generation are already
        // durable, so the publication stands. Only the unlinks of older
        // generations may revert after a crash; those files are unselected and
        // the next publish deletes them again. The caller learns it by name.
        syncDirectoryFault(dir, io, fault, .directory_sync) catch return error.CheckpointCleanupNotDurable;
    }
    return manifest;
}

/// CP-TEMP-CLEANUP stale-temporary removal. DESTRUCTIVE; only reachable through
/// the default-off Database option `checkpoint_temp_cleanup_on_open`
/// (default-off destructive behaviour). A file is provably stale when: it is a
/// direct child named `.rural-cp-<[A-Za-z0-9-]+>` ending in -image, -manifest or
/// -current, or containing -orphan- (R-STUCK marker temporaries); it is a regular
/// file with one link, not a symlink; its mtime is at least `temp_cleanup_grace`
/// old; and the caller holds the store's exclusive journal lock with no publish
/// in flight (Database.open, before the handle exists). No temporary is ever
/// referenced by CURRENT, a manifest or a generation name. Phase 1 validates and
/// hashes everything (stack buffers only, so no allocation and no OOM); any
/// anomaly returns with nothing deleted. Phase 2 appends one JSON line per file
/// to `checkpoint-temp-cleanup.log` (torn-tail newline guard, synced) and then
/// deletes it. Up to `max_temp_cleanup_batch` files per pass; the rest wait.
pub const temp_cleanup_grace: Io.Duration = .fromNanoseconds(std.time.ns_per_hour);
pub const temp_cleanup_log_name = "checkpoint-temp-cleanup.log";
pub const max_temp_cleanup_batch: usize = 64;
pub const max_temp_scan_entries: usize = 4096;
pub const TempCleanupReport = struct { deleted: usize = 0, deferred: usize = 0 };

pub fn isCheckpointTempName(name: []const u8) bool {
    if (name.len <= temp_prefix.len or name.len > 96 or !std.mem.startsWith(u8, name, temp_prefix)) return false;
    for (name[temp_prefix.len..]) |c| if (!(std.ascii.isAlphanumeric(c) or c == '-')) return false;
    return std.mem.endsWith(u8, name, "-image") or std.mem.endsWith(u8, name, "-manifest") or
        std.mem.endsWith(u8, name, "-current") or std.mem.indexOf(u8, name, "-orphan-") != null;
}

const TempPlan = struct { name: TempName = .{}, sha256: [32]u8 = undefined, size: u64 = 0 };

pub fn cleanupStaleTemps(io: Io, dir: Io.Dir, now: Io.Timestamp, grace: Io.Duration) !TempCleanupReport {
    if (grace.toNanoseconds() <= 0) return error.InvalidGrace;
    var report: TempCleanupReport = .{};
    var plan: [max_temp_cleanup_batch]TempPlan = undefined;
    var plan_len: usize = 0;
    {
        var listing = try dir.openDir(io, ".", .{ .iterate = true, .follow_symlinks = false });
        defer listing.close(io);
        var iterator = listing.iterate();
        var entries: usize = 0;
        while (try iterator.next(io)) |entry| {
            entries += 1;
            if (entries > max_temp_scan_entries) return error.CheckpointInventoryLimit;
            if (!isCheckpointTempName(entry.name)) continue;
            const stat = try dir.statFile(io, entry.name, .{ .follow_symlinks = false });
            if (stat.kind != .file or stat.nlink != 1) return error.UnsafeCheckpointTemp;
            if (now.toNanoseconds() - stat.mtime.toNanoseconds() < grace.toNanoseconds() or plan_len == max_temp_cleanup_batch) {
                report.deferred += 1;
                continue;
            }
            const file = try dir.openFile(io, entry.name, .{ .follow_symlinks = false });
            defer file.close(io);
            const before = try file.stat(io);
            if (before.kind != .file or before.nlink != 1 or before.mtime.nanoseconds != stat.mtime.nanoseconds) return error.FileChangedDuringRead;
            const digest = try hashFilePrefix(io, file, before.size);
            const after = try file.stat(io);
            if (after.size != before.size or after.mtime.nanoseconds != before.mtime.nanoseconds) return error.FileChangedDuringRead;
            var item: TempPlan = .{ .sha256 = digest, .size = before.size };
            @memcpy(item.name.buffer[0..entry.name.len], entry.name);
            item.name.len = entry.name.len;
            plan[plan_len] = item;
            plan_len += 1;
        }
    }
    for (plan[0..plan_len]) |*item| {
        var line_buffer: [384]u8 = undefined;
        const line = try std.fmt.bufPrint(&line_buffer, "{{\"path\":\"{s}\",\"sha256\":\"{s}\",\"size\":{d},\"reason\":\"stale_checkpoint_temp\",\"deleted_ns\":{d}}}\n", .{ item.name.slice(), std.fmt.bytesToHex(item.sha256, .lower), item.size, now.toNanoseconds() });
        try appendCleanupLog(io, dir, line);
        try dir.deleteFile(io, item.name.slice());
        report.deleted += 1;
    }
    if (plan_len != 0) try syncDirectory(dir, io);
    return report;
}

fn appendCleanupLog(io: Io, dir: Io.Dir, line: []const u8) !void {
    const file = try dir.createFile(io, temp_cleanup_log_name, .{ .read = true, .truncate = false, .permissions = .fromMode(0o600) });
    defer file.close(io);
    const before = try file.stat(io);
    if (before.kind != .file or before.nlink != 1) return error.UnsafeCheckpointFile;
    var offset = before.size;
    if (offset != 0) {
        var last: [1]u8 = undefined;
        if (try file.readPositionalAll(io, &last, offset - 1) != 1) return error.FileChangedDuringRead;
        if (last[0] != '\n') {
            try file.writePositionalAll(io, "\n", offset);
            try file.sync(io);
            offset += 1;
        }
    }
    try file.writePositionalAll(io, line, offset);
    try file.sync(io);
    try syncDirectory(dir, io);
}

fn readExact(allocator: Allocator, io: Io, dir: Io.Dir, name: []const u8, maximum: usize) ![]u8 {
    const file = try dir.openFile(io, name, .{ .follow_symlinks = false });
    defer file.close(io);
    const before = try file.stat(io);
    if (before.kind != .file or before.nlink != 1 or before.permissions.toMode() & 0o077 != 0)
        return error.UnsafeCheckpointFile;
    if (before.size > maximum) return error.ImageLimitExceeded;
    const size = std.math.cast(usize, before.size) orelse return error.ImageLimitExceeded;
    const bytes = try allocator.alloc(u8, size);
    errdefer allocator.free(bytes);
    if (try file.readPositionalAll(io, bytes, 0) != size) return error.FileChangedDuringRead;
    const after = try file.stat(io);
    if (after.size != before.size or after.mtime.nanoseconds != before.mtime.nanoseconds or
        after.ctime.nanoseconds != before.ctime.nanoseconds) return error.FileChangedDuringRead;
    return bytes;
}
/// Validation only (no sync, no deletion): the generation manifest named by an
/// already-decoded CURRENT hashes to its manifest_sha256 and names the same
/// store and generation. Used to qualify an exact intended CURRENT.
pub fn verifySelectedManifest(allocator: Allocator, io: Io, dir: Io.Dir, current: Current) !void {
    const manifest_name = generationName("manifest-", current.generation);
    const manifest_bytes = try readExact(allocator, io, dir, &manifest_name, manifest_size);
    defer allocator.free(manifest_bytes);
    if (!std.mem.eql(u8, &hash(manifest_bytes), &current.manifest_sha256)) return error.ChecksumMismatch;
    const manifest = try decodeManifest(manifest_bytes);
    if (manifest.identity.generation != current.generation or !std.mem.eql(u8, &manifest.identity.store_id, &current.store_id)) return error.IdentityMismatch;
}
pub const Loaded = struct {
    image: DecodedImage,
    manifest: Manifest,
    current: Current,
    pub fn deinit(self: *Loaded) void {
        self.image.deinit();
    }
};
pub fn load(allocator: Allocator, io: Io, dir: Io.Dir, expected_store: [16]u8, limits: Limits) !Loaded {
    const current_bytes = try readExact(allocator, io, dir, "CURRENT", current_size);
    defer allocator.free(current_bytes);
    const current = try decodeCurrent(current_bytes);
    if (!std.mem.eql(u8, &current.store_id, &expected_store)) return error.StoreMismatch;
    const manifest_name = generationName("manifest-", current.generation);
    const manifest_bytes = try readExact(allocator, io, dir, &manifest_name, manifest_size);
    defer allocator.free(manifest_bytes);
    if (!std.mem.eql(u8, &hash(manifest_bytes), &current.manifest_sha256)) return error.ChecksumMismatch;
    const manifest = try decodeManifest(manifest_bytes);
    if (manifest.identity.generation != current.generation or !std.mem.eql(u8, &manifest.identity.store_id, &expected_store)) return error.IdentityMismatch;
    if (manifest.image_length > limits.max_image_bytes) return error.ImageLimitExceeded;
    const image_name = generationName("checkpoint-", current.generation);
    const image_file = try dir.openFile(io, &image_name, .{ .follow_symlinks = false });
    defer image_file.close(io);
    const image = try decodeImageFile(allocator, io, image_file, manifest, limits);
    return .{ .image = image, .manifest = manifest, .current = current };
}

pub const SuffixStatus = enum { clean, torn_final_frame };
pub const Suffix = struct {
    frames: []frame.Frame,
    status: SuffixStatus,
    pub fn deinit(self: *Suffix, allocator: Allocator) void {
        allocator.free(self.frames);
    }
};
/// The caller supplies exactly the journal slice starting at the trusted covered offset.
/// Payload borrows suffix; caller retains its bytes through frame consumption.
pub fn inspectSuffix(allocator: Allocator, suffix: []const u8, covered_sequence: u64, limits: Limits) !Suffix {
    if (suffix.len > limits.max_suffix_bytes) return error.SuffixLimitExceeded;
    var list: std.ArrayList(frame.Frame) = .empty;
    errdefer list.deinit(allocator);
    var at: usize = 0;
    var sequence = covered_sequence;
    while (at < suffix.len) {
        const decoded = frame.decode(suffix[at..], limits.max_frame_payload) catch |err| switch (err) {
            error.Incomplete => {
                const tail = suffix[at..];
                if (tail.len >= 12 and std.mem.readInt(u16, tail[10..12], .little) != @intFromEnum(frame.RecordKind.transaction)) return error.InvalidSuffix;
                const expected = std.math.add(u64, sequence, 1) catch return error.InvalidSuffix;
                if (tail.len >= 24 and std.mem.readInt(u64, tail[16..24], .little) != expected) return error.InvalidSuffix;
                return .{ .frames = try list.toOwnedSlice(allocator), .status = .torn_final_frame };
            },
            else => return error.InvalidSuffix,
        };
        if (decoded.frame.kind != .transaction) return error.InvalidSuffix;
        sequence = std.math.add(u64, sequence, 1) catch return error.InvalidSuffix;
        if (decoded.frame.sequence != sequence) return error.InvalidSuffix;
        try list.append(allocator, decoded.frame);
        at += decoded.consumed;
    }
    return .{ .frames = try list.toOwnedSlice(allocator), .status = .clean };
}

/// Borrows the caller's open journal file. One scratch buffer and one frame are
/// retained at a time. The caller drains this reader before closing the file.
pub const SuffixReader = struct {
    allocator: Allocator,
    io: Io,
    file: Io.File,
    scratch: []u8,
    size: u64,
    mtime: Io.Timestamp,
    ctime: Io.Timestamp,
    position: u64,
    sequence: u64,
    max_payload: usize,
    transactions_only: bool = true,
    pub const Next = union(enum) { frame: frame.Frame, end, torn_final_frame };
    const ReadBoundary = struct { segment: u32 = 1, store_id: [16]u8, sequence: u64, journal_offset: u64 };

    pub fn init(allocator: Allocator, io: Io, file: Io.File, identity: Identity, limits: Limits) !SuffixReader {
        return initAt(allocator, io, file, identity, limits, identity.journal_offset);
    }

    /// `suffix_start` is the first byte of frames after the covered prefix.
    /// For a full journal that is `identity.journal_offset`. For a compacted
    /// journal (version 3) it is the end of the file header.
    pub fn initAt(allocator: Allocator, io: Io, file: Io.File, identity: Identity, limits: Limits, suffix_start: u64) !SuffixReader {
        return initBoundary(allocator, io, file, .{ .store_id = identity.store_id, .sequence = identity.sequence, .journal_offset = identity.journal_offset, .segment = identity.segment }, limits, suffix_start, true);
    }

    /// Full recovery borrows the validated live journal; no checkpoint identity
    /// or immutable replay image is invented. Payload lives until next/deinit.
    pub fn initFullJournal(allocator: Allocator, source: *journal.Journal, limits: Limits) !SuffixReader {
        var reader = try initBoundary(allocator, source.io, source.file, .{
            .store_id = try source.storeId(),
            .sequence = source.base_sequence,
            .journal_offset = if (source.base_sequence != 0) source.base_offset else source.header_size,
        }, limits, source.header_size, false);
        errdefer reader.deinit();
        if (reader.size != source.size) return error.JournalChangedDuringRead;
        return reader;
    }

    fn initBoundary(allocator: Allocator, io: Io, file: Io.File, identity: ReadBoundary, limits: Limits, suffix_start: u64, transactions_only: bool) !SuffixReader {
        const stat = try file.stat(io);
        if (stat.kind != .file or stat.nlink != 1 or stat.size < suffix_start or
            identity.journal_offset < journal.file_header_size) return error.InvalidJournalBoundary;
        if (stat.size - suffix_start > limits.max_suffix_bytes) return error.SuffixLimitExceeded;
        var header: [journal.file_header_size_max]u8 = undefined;
        const header_want = @min(header.len, stat.size);
        if (try file.readPositionalAll(io, header[0..header_want], 0) != header_want) return error.JournalChangedDuringRead;
        const decoded = frame.decode(header[0..header_want], journal.file_header_payload_v3) catch return error.InvalidJournalHeader;
        if (decoded.frame.kind != .catalog or decoded.frame.sequence != 0 or
            decoded.frame.payload.len < 32 or !std.mem.eql(u8, decoded.frame.payload[0..8], "RURALJNL"))
            return error.InvalidJournalHeader;
        const version = std.mem.readInt(u32, decoded.frame.payload[8..12], .little);
        if (!std.mem.eql(u8, decoded.frame.payload[16..32], &identity.store_id)) return error.StoreMismatch;
        if (identity.segment == 0) return error.InvalidJournalBoundary;
        if (identity.segment >= 2) {
            if (version != 5 or decoded.frame.payload.len != journal.file_header_payload_v3 or
                !std.mem.eql(u8, decoded.frame.payload[12..16], "\x00\x00\x00\x00") or
                std.mem.readInt(u64, decoded.frame.payload[32..40], .little) > identity.sequence or
                suffix_start < decoded.consumed) return error.InvalidJournalBoundary;
        } else if (version == journal.file_version) {
            if (decoded.consumed != journal.file_header_size or decoded.frame.payload.len != 32 or
                !std.mem.eql(u8, decoded.frame.payload[0..16], "RURALJNL\x04\x00\x00\x00\x00\x00\x00\x00") or
                suffix_start != identity.journal_offset)
                return error.StoreMismatch;
        } else if (version == journal.file_version_compact) {
            if (decoded.frame.payload.len != journal.file_header_payload_v3 or
                !std.mem.eql(u8, decoded.frame.payload[12..16], "\x00\x00\x00\x00"))
                return error.InvalidJournalHeader;
            const base_sequence = std.mem.readInt(u64, decoded.frame.payload[32..40], .little);
            const base_offset = std.mem.readInt(u64, decoded.frame.payload[40..48], .little);
            if (base_sequence != identity.sequence or base_offset != identity.journal_offset or
                suffix_start != decoded.consumed)
                return error.StoreMismatch;
        } else return error.InvalidJournalHeader;
        const after = try file.stat(io);
        if (after.size != stat.size or after.mtime.nanoseconds != stat.mtime.nanoseconds or
            after.ctime.nanoseconds != stat.ctime.nanoseconds) return error.JournalChangedDuringRead;
        const capacity = std.math.add(usize, frame.header_size, @min(limits.max_frame_payload, limits.max_suffix_bytes)) catch return error.SuffixLimitExceeded;
        return .{ .allocator = allocator, .io = io, .file = file, .scratch = try allocator.alloc(u8, capacity), .size = stat.size, .mtime = stat.mtime, .ctime = stat.ctime, .position = suffix_start, .sequence = identity.sequence, .max_payload = limits.max_frame_payload, .transactions_only = transactions_only };
    }
    pub fn deinit(self: *SuffixReader) void {
        self.allocator.free(self.scratch);
        self.* = undefined;
    }
    fn unchanged(self: *SuffixReader) !void {
        const stat = try self.file.stat(self.io);
        if (stat.kind != .file or stat.nlink != 1 or stat.size != self.size or
            stat.mtime.nanoseconds != self.mtime.nanoseconds or
            stat.ctime.nanoseconds != self.ctime.nanoseconds) return error.JournalChangedDuringRead;
    }
    pub fn next(self: *SuffixReader) !Next {
        try self.unchanged();
        if (self.position == self.size) return .end;
        const remaining = self.size - self.position;
        const header_read: usize = @intCast(@min(remaining, frame.header_size));
        if (try self.file.readPositionalAll(self.io, self.scratch[0..header_read], self.position) != header_read)
            return error.JournalChangedDuringRead;
        _ = frame.decode(self.scratch[0..header_read], self.max_payload) catch |err| switch (err) {
            error.Incomplete => null,
            else => return error.InvalidSuffix,
        };
        if (self.transactions_only and header_read >= 12 and std.mem.readInt(u16, self.scratch[10..12], .little) != @intFromEnum(frame.RecordKind.transaction))
            return error.InvalidSuffix;
        const expected = std.math.add(u64, self.sequence, 1) catch return error.InvalidSuffix;
        if (header_read >= 24 and std.mem.readInt(u64, self.scratch[16..24], .little) != expected)
            return error.InvalidSuffix;
        if (header_read < frame.header_size) {
            try self.unchanged();
            return .torn_final_frame;
        }
        // decode() already checked magic/version/kind/reserved/length admission.
        const length = std.mem.readInt(u64, self.scratch[24..32], .little);
        if (length > self.max_payload) return error.InvalidSuffix;
        const total_u64 = std.math.add(u64, frame.header_size, length) catch return error.InvalidSuffix;
        if (total_u64 > remaining) {
            try self.unchanged();
            return .torn_final_frame;
        }
        if (length > self.scratch.len - frame.header_size) return error.SuffixLimitExceeded;
        const total: usize = @intCast(total_u64);
        if (try self.file.readPositionalAll(self.io, self.scratch[frame.header_size..total], self.position + frame.header_size) != total - frame.header_size)
            return error.JournalChangedDuringRead;
        const decoded = frame.decode(self.scratch[0..total], self.max_payload) catch return error.InvalidSuffix;
        if ((self.transactions_only and decoded.frame.kind != .transaction) or decoded.frame.sequence != expected) return error.InvalidSuffix;
        try self.unchanged();
        self.position += total;
        self.sequence = expected;
        return .{ .frame = decoded.frame };
    }
};

test "checkpoint segment image and manifest round trips and legacy layouts" {
    const limits: Limits = .{
        .max_branches = 4,
        .max_receipts = 4,
        .max_records_per_branch = 4,
        .max_key_bytes = 64,
        .max_value_bytes = 64,
        .max_suffix_bytes = 4096,
        .max_frame_payload = 1024,
    };
    const image: dto.Image = .{
        .sequence = 0,
        .branches = &.{},
        .receipts = &.{},
        .context = .{ .authorization_epoch = 1, .catalog_version = 1 },
        .receipt_epochs = .{ .active = 1, .floor = 1, .max_sealed = 1 },
        .receipt_sequence_floor = 1,
    };
    for ([_]u32{ 1, 7 }) |segment| {
        const identity: Identity = .{
            .segment = segment,
            .store_id = [_]u8{1} ** 16,
            .generation = 1,
            .sequence = 0,
            .journal_offset = journal.file_header_size,
            .prefix_sha256 = [_]u8{2} ** 32,
        };
        const bytes = try encodeImage(std.testing.allocator, &image, identity, limits);
        defer std.testing.allocator.free(bytes);
        const header = try decodeImageHeader(bytes, bytes.len, limits);
        try std.testing.expectEqualDeep(identity, header.identity);
        var decoded = try decodeImage(std.testing.allocator, bytes, limits);
        defer decoded.deinit();
        try std.testing.expectEqualDeep(identity, decoded.identity);
        const manifest: Manifest = .{ .identity = identity, .image_length = bytes.len, .image_sha256 = hash(bytes) };
        const encoded = encodeManifest(manifest);
        try std.testing.expectEqualDeep(manifest, try decodeManifest(&encoded));

        var legacy_manifest: [160]u8 = encoded[0..160].*;
        std.mem.writeInt(u16, legacy_manifest[8..10], 1, .little);
        std.mem.writeInt(u16, legacy_manifest[10..12], 160, .little);
        @memcpy(legacy_manifest[128..160], &hash(legacy_manifest[0..128]));
        try std.testing.expectEqual(@as(u32, 1), (try decodeManifest(&legacy_manifest)).identity.segment);

        const legacy = try std.testing.allocator.alloc(u8, bytes.len - 4);
        defer std.testing.allocator.free(legacy);
        @memcpy(legacy[0..136], bytes[0..136]);
        @memcpy(legacy[136..], bytes[140..]);
        std.mem.writeInt(u16, legacy[8..10], 2, .little);
        std.mem.writeInt(u16, legacy[10..12], 136, .little);
        @memset(legacy[104..136], 0);
        @memcpy(legacy[104..136], &hash(legacy));
        try std.testing.expectEqual(@as(u32, 1), (try decodeImageHeader(legacy, legacy.len, limits)).identity.segment);
        var legacy_decoded = try decodeImage(std.testing.allocator, legacy, limits);
        defer legacy_decoded.deinit();
        try std.testing.expectEqual(@as(u32, 1), legacy_decoded.identity.segment);

        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const file = try tmp.dir.createFile(std.testing.io, "image", .{
            .read = true,
            .permissions = .fromMode(0o600),
        });
        defer file.close(std.testing.io);
        try file.writePositionalAll(std.testing.io, bytes, 0);
        var from_file = try decodeImageFile(std.testing.allocator, std.testing.io, file, manifest, limits);
        defer from_file.deinit();
        try std.testing.expectEqualDeep(identity, from_file.identity);
        var wrong_manifest = manifest;
        wrong_manifest.identity.segment = segment + 1;
        try std.testing.expectError(error.IdentityMismatch, decodeImageFile(std.testing.allocator, std.testing.io, file, wrong_manifest, limits));
        const old_file = try tmp.dir.createFile(std.testing.io, "legacy", .{
            .read = true,
            .permissions = .fromMode(0o600),
        });
        defer old_file.close(std.testing.io);
        try old_file.writePositionalAll(std.testing.io, legacy, 0);
        var old_manifest = manifest;
        old_manifest.identity.segment = 1;
        old_manifest.image_length = legacy.len;
        old_manifest.image_sha256 = hash(legacy);
        var old_from_file = try decodeImageFile(std.testing.allocator, std.testing.io, old_file, old_manifest, limits);
        defer old_from_file.deinit();
        try std.testing.expectEqual(@as(u32, 1), old_from_file.identity.segment);

        std.mem.writeInt(u32, bytes[136..140], 0, .little);
        try std.testing.expectError(error.InvalidCheckpoint, decodeImageHeader(bytes, bytes.len, limits));
    }
}

test "checkpoint with zero events yields a valid empty checkpoint" {
    const limits: Limits = .{
        .max_branches = 4,
        .max_receipts = 4,
        .max_records_per_branch = 4,
        .max_key_bytes = 64,
        .max_value_bytes = 64,
        .max_suffix_bytes = 4096,
        .max_frame_payload = 1024,
    };
    const image: dto.Image = .{
        .sequence = 0,
        .branches = &.{},
        .receipts = &.{},
        .context = .{ .authorization_epoch = 5, .catalog_version = 9 },
        .receipt_epochs = .{ .active = 4, .floor = 3, .max_sealed = 2 },
        .receipt_sequence_floor = 1,
    };
    const identity: Identity = .{
        .segment = 2,
        .store_id = [_]u8{7} ** 16,
        .generation = 1,
        .sequence = 0,
        .journal_offset = journal.file_header_size + 3,
        .prefix_sha256 = [_]u8{9} ** 32,
    };
    const bytes = try encodeImage(std.testing.allocator, &image, identity, limits);
    defer std.testing.allocator.free(bytes);
    try std.testing.expectEqual(image_header_size + 161, bytes.len);
    var decoded = try decodeImage(std.testing.allocator, bytes, limits);
    defer decoded.deinit();
    try std.testing.expectEqualDeep(identity, decoded.identity);
    try std.testing.expectEqual(@as(usize, 0), decoded.owned.image.branches.len);
    try std.testing.expectEqual(@as(usize, 0), decoded.owned.image.receipts.len);
    try std.testing.expectEqual(@as(u64, 0), decoded.owned.image.sequence);
    try std.testing.expectEqual(@as(u64, 5), decoded.owned.image.context.authorization_epoch);
    try std.testing.expectEqual(@as(u64, 9), decoded.owned.image.context.catalog_version);
    try std.testing.expectEqual(@as(u64, 4), decoded.owned.image.receipt_epochs.active);
    try std.testing.expectEqual(@as(?[112]u8, null), decoded.owned.image.profile_anchor);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    _ = try publish(std.testing.allocator, std.testing.io, tmp.dir, bytes, identity, "n1", limits);
    var loaded = try load(std.testing.allocator, std.testing.io, tmp.dir, identity.store_id, limits);
    defer loaded.deinit();
    try std.testing.expectEqualDeep(identity, loaded.manifest.identity);
    try std.testing.expectEqual(@as(usize, 0), loaded.image.owned.image.branches.len);

    var suffix = try inspectSuffix(std.testing.allocator, "", 0, limits);
    defer suffix.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 0), suffix.frames.len);
    try std.testing.expectEqual(SuffixStatus.clean, suffix.status);
}
