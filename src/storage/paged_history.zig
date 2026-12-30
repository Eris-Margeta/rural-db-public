//! Selected-run canonical TX4 history. Physical bytes confer no admission authority.
const std = @import("std");
const state = @import("../engine/state.zig");
const codec = @import("../engine/intent_codec.zig");
const disk = @import("paged_store.zig");
const ledger = @import("paged_receipts.zig");
pub const frame_size = 64;
pub const payload_size = 8128;
pub const max_encoded = 67724;
pub const max_chunks = 9;
const magic = "RURALHI1";
pub const limits: codec.Limits = .{ .max_encoded_bytes = max_encoded, .max_mutations = 8, .max_key_bytes = 247, .max_value_bytes = 8192 };
pub fn key(sequence: u64, ordinal: u16) [11]u8 {
    var result: [11]u8 = undefined;
    result[0] = 5;
    std.mem.writeInt(u64, result[1..9], sequence, .big);
    std.mem.writeInt(u16, result[9..11], ordinal, .big);
    return result;
}
pub fn chunkCount(total: usize) !usize {
    if (total == 0 or total > max_encoded) return error.InvalidHistory;
    return (total + payload_size - 1) / payload_size;
}
pub const Encoded = struct {
    allocator: std.mem.Allocator,
    bytes: []u8,
    sequence: u64,
    count: usize,
    pub fn deinit(self: *Encoded) void {
        self.allocator.free(self.bytes);
        self.* = undefined;
    }
    pub fn chunk(self: *const Encoded, ordinal: usize) []const u8 {
        std.debug.assert(ordinal < self.count);
        const start = ordinal * (frame_size + payload_size);
        return self.bytes[start..@min(start + frame_size + payload_size, self.bytes.len)];
    }
};
/// Both allocations are charged to the same native working owner. Peak is
/// at most 67724 + (67724 + 9*64); canonical temporary drains before return.
pub fn encode(a: std.mem.Allocator, request: state.Request, sequence: u64) !Encoded {
    if (sequence == 0) return error.InvalidHistory;
    const canonical = try codec.encode(a, request, limits);
    defer a.free(canonical);
    const count = try chunkCount(canonical.len);
    const bytes = try a.alloc(u8, canonical.len + count * frame_size);
    errdefer a.free(bytes);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(canonical, &digest, .{});
    for (0..count) |ordinal| {
        const offset = ordinal * payload_size;
        const data = canonical[offset..@min(offset + payload_size, canonical.len)];
        const start = ordinal * (frame_size + payload_size);
        const frame = bytes[start..][0..frame_size];
        @memcpy(frame[0..8], magic);
        std.mem.writeInt(u64, frame[8..16], sequence, .little);
        std.mem.writeInt(u64, frame[16..24], request.receipt_epoch, .little);
        std.mem.writeInt(u32, frame[24..28], @intCast(canonical.len), .little);
        std.mem.writeInt(u16, frame[28..30], @intCast(count), .little);
        std.mem.writeInt(u16, frame[30..32], @intCast(ordinal), .little);
        @memcpy(frame[32..64], &digest);
        @memcpy(bytes[start + frame_size ..][0..data.len], data);
    }
    return .{ .allocator = a, .bytes = bytes, .sequence = sequence, .count = count };
}
fn checkFrame(bytes: []const u8, sequence: u64, ordinal: usize) !struct { total: usize, count: usize, epoch: u64, digest: [32]u8 } {
    if (bytes.len < frame_size or !std.mem.eql(u8, bytes[0..8], magic) or
        std.mem.readInt(u64, bytes[8..16], .little) != sequence or std.mem.readInt(u16, bytes[30..32], .little) != ordinal) return error.InvalidHistory;
    const total: usize = std.mem.readInt(u32, bytes[24..28], .little);
    const count = try chunkCount(total);
    const epoch = std.mem.readInt(u64, bytes[16..24], .little);
    if (epoch == 0 or ordinal >= count or std.mem.readInt(u16, bytes[28..30], .little) != count) return error.InvalidHistory;
    const payload_bytes: usize = @min(payload_size, total - ordinal * payload_size);
    if (bytes.len != frame_size + payload_bytes) return error.InvalidHistory;
    return .{ .total = total, .count = count, .epoch = epoch, .digest = bytes[32..64].* };
}
/// Caller owns canonical and page buffers. Returned payload borrows canonical.
/// This validates bytes only; current floor/authority and capture pin are owner obligations.
pub fn readInto(view: *const disk.NativeReadView, receipt: ledger.Receipt, canonical: []u8, page: []u8, counters: ?*disk.Counters) ![]const u8 {
    const first_key = key(receipt.sequence, 0);
    const first = (try view.getInto(&first_key, page, counters)) orelse return error.InvalidHistory;
    const header = try checkFrame(first, receipt.sequence, 0);
    if (header.epoch != receipt.receipt_epoch) return error.InvalidHistory;
    if (canonical.len < header.total) return error.BufferTooSmall;
    @memcpy(canonical[0 .. first.len - frame_size], first[frame_size..]);
    for (1..header.count) |ordinal| {
        const next_key = key(receipt.sequence, @intCast(ordinal));
        const bytes = (try view.getInto(&next_key, page, counters)) orelse return error.InvalidHistory;
        const next = try checkFrame(bytes, receipt.sequence, ordinal);
        if (next.total != header.total or next.count != header.count or next.epoch != header.epoch or !std.mem.eql(u8, &next.digest, &header.digest)) return error.InvalidHistory;
        @memcpy(canonical[ordinal * payload_size ..][0 .. bytes.len - frame_size], bytes[frame_size..]);
    }
    const result = canonical[0..header.total];
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(result, &digest, .{});
    if (!std.mem.eql(u8, &digest, &header.digest)) return error.InvalidHistory;
    return result;
}
pub fn decodeValidated(a: std.mem.Allocator, bytes: []const u8, receipt: ledger.Receipt) !codec.Decoded {
    var decoded = try codec.decode(a, bytes, limits);
    errdefer decoded.deinit();
    const r = decoded.request;
    if (r.receipt_epoch != receipt.receipt_epoch or !std.mem.eql(u8, &r.request_id, &receipt.request_id) or
        !std.mem.eql(u8, &r.request_hash, &receipt.request_hash) or !std.meta.eql(r.logical_request_hash, receipt.logical_request_hash) or
        !std.mem.eql(u8, &r.request_hash, &state.Engine.hashCommand(r.command))) return error.InvalidHistory;
    const kind: ledger.Receipt = receipt;
    switch (r.command) {
        .batch => |b| if (kind.kind != .batch or kind.branch_id != b.branch_id) return error.InvalidHistory,
        .fork => |b| if (kind.kind != .fork or kind.branch_id != b.target_branch_id) return error.InvalidHistory,
        .drop => |b| if (kind.kind != .drop or kind.branch_id != b.branch_id) return error.InvalidHistory,
        .advance_versions => if (kind.kind != .advance_versions) return error.InvalidHistory,
        .rotate_receipts => if (kind.kind != .rotate_receipts) return error.InvalidHistory,
        .complete_profile => if (kind.kind != .complete_profile or kind.branch_id != 2) return error.InvalidHistory,
    }
    return decoded;
}
pub fn validateRequest(a: std.mem.Allocator, bytes: []const u8, receipt: ledger.Receipt) !void {
    var decoded = try decodeValidated(a, bytes, receipt);
    decoded.deinit();
}
pub const Frame = struct { sequence: u64, payload: []const u8 };
/// Immutable pinned canonical history only. The backend checks fresh current
/// authority/floor at capture; this owner cannot grant mutation admission.
pub const Reader = struct {
    allocator: std.mem.Allocator,
    view: disk.NativeReadView,
    canonical: []u8,
    page: []u8,
    next_sequence: u64,
    remaining_bytes: u64,
    done: bool = false,
    pub fn init(a: std.mem.Allocator, view: *const disk.NativeReadView, after: u64, max_bytes: u64) !Reader {
        const root = view.physicalIdentity();
        if (after < root.receipt_sequence_floor - 1) return error.ReceiptExpired;
        if (after > root.sequence or max_bytes == 0) return error.InvalidHistoryCursor;
        const canonical = try a.alloc(u8, max_encoded);
        errdefer a.free(canonical);
        const page = try a.alloc(u8, 8192);
        errdefer a.free(page);
        var pin = try view.clone();
        errdefer pin.deinit();
        return .{ .allocator = a, .view = pin, .canonical = canonical, .page = page, .next_sequence = if (after == root.sequence) after else after + 1, .remaining_bytes = max_bytes, .done = after == root.sequence };
    }
    pub fn deinit(self: *Reader) void {
        self.view.deinit();
        self.allocator.free(self.page);
        self.allocator.free(self.canonical);
        self.* = undefined;
    }
    pub fn next(self: *Reader) !?Frame {
        return self.nextObserved(null);
    }
    pub fn nextObserved(self: *Reader, counters: ?*disk.Counters) !?Frame {
        if (self.done) return null;
        const seq = self.next_sequence;
        const receipt_key = ledger.sequenceKey(seq);
        const receipt_bytes = (try self.view.getInto(&receipt_key, self.page, counters)) orelse return error.InvalidHistory;
        const receipt = try ledger.decode(receipt_bytes);
        if (receipt.sequence != seq) return error.InvalidHistory;
        const payload = try readInto(&self.view, receipt, self.canonical, self.page, counters);
        if (payload.len > self.remaining_bytes) return error.HistoryByteLimit;
        try validateRequest(self.allocator, payload, receipt);
        self.remaining_bytes -= payload.len;
        if (seq == self.view.physicalIdentity().sequence) self.done = true else self.next_sequence += 1;
        return .{ .sequence = seq, .payload = payload };
    }
};

pub const ChunkShape = struct { sequence: u64, ordinal: u16, total: usize, count: usize, epoch: u64, digest: [32]u8 };
/// Intrinsic frame facts only. Complete chunk coverage and canonical digest
/// validation remain obligations of the caller's pinned history owner.
pub fn validateChunkShape(address: []const u8, bytes: []const u8, root: disk.RootId) !ChunkShape {
    if (address.len != 11 or address[0] != 5) return error.InvalidHistory;
    const sequence = std.mem.readInt(u64, address[1..9], .big);
    const ordinal = std.mem.readInt(u16, address[9..11], .big);
    const header = try checkFrame(bytes, sequence, ordinal);
    if (sequence < root.receipt_sequence_floor or sequence > root.sequence or
        header.epoch < root.receipt_floor or header.epoch > root.receipt_epoch) return error.InvalidHistory;
    return .{ .sequence = sequence, .ordinal = ordinal, .total = header.total, .count = header.count, .epoch = header.epoch, .digest = header.digest };
}
/// Intrinsic tag05 row validation, used by the complete physical inventory.
pub fn validateChunk(address: []const u8, bytes: []const u8, root: disk.RootId) !void {
    _ = try validateChunkShape(address, bytes, root);
}
