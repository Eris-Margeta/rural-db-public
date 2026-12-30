//! Canonical disk receipt values/navigation only. Admission and publication are not here.
const std = @import("std");
const disk = @import("paged_store.zig");
const epochs = @import("../engine/receipt_epochs.zig");
const image = @import("../engine/checkpoint_image.zig");
pub const Receipt = image.Receipt;
pub const encoded_size = 128;
pub const logical_key_capacity = 247;
pub const max_sealed = 2;
/// Rows count successful validation; point_checks counts attempted counterpart
/// reads, including missing/corrupt/failed IO. Native Counters charge navigation.
pub const Work = struct { sequence_rows: u64 = 0, identity_rows: u64 = 0, point_checks: u64 = 0, admitted_read_bytes: u64 = 0 };

pub fn logicalKey(branch: u64, logical: []const u8, output: []u8) ![]const u8 {
    if (branch == 0 or logical.len == 0 or logical.len > logical_key_capacity) return error.LogicalKeyLimit;
    if (output.len < 9 + logical.len) return error.BufferTooSmall;
    output[0] = 1;
    std.mem.writeInt(u64, output[1..9], branch, .big);
    @memcpy(output[9..][0..logical.len], logical);
    return output[0 .. 9 + logical.len];
}
pub fn sequenceKey(sequence: u64) [9]u8 {
    var key: [9]u8 = undefined;
    key[0] = 2;
    std.mem.writeInt(u64, key[1..9], sequence, .big);
    return key;
}
pub fn identityKey(epoch: u64, id: [16]u8) [25]u8 {
    var key: [25]u8 = undefined;
    key[0] = 3;
    std.mem.writeInt(u64, key[1..9], epoch, .big);
    @memcpy(key[9..25], &id);
    return key;
}
fn validateReceipt(r: Receipt) !void {
    if (r.receipt_epoch == 0 or r.sequence == 0) return error.InvalidReceipt;
    const control = r.kind == .advance_versions or r.kind == .rotate_receipts;
    if (control != (r.branch_id == 0) or (control and r.head != 0) or (!control and r.head != r.sequence)) return error.InvalidReceipt;
}
pub fn encode(r: Receipt) ![encoded_size]u8 {
    try validateReceipt(r);
    var bytes: [encoded_size]u8 = @splat(0);
    std.mem.writeInt(u64, bytes[0..8], r.receipt_epoch, .little);
    std.mem.writeInt(u64, bytes[8..16], r.sequence, .little);
    std.mem.writeInt(u64, bytes[16..24], r.branch_id, .little);
    std.mem.writeInt(u64, bytes[24..32], r.head, .little);
    @memcpy(bytes[32..48], &r.request_id);
    @memcpy(bytes[48..80], &r.request_hash);
    if (r.logical_request_hash) |hash| {
        @memcpy(bytes[80..112], &hash);
        bytes[113] = 1;
    }
    bytes[112] = @intFromEnum(r.kind);
    return bytes;
}
pub fn decode(bytes: []const u8) !Receipt {
    if (bytes.len != encoded_size or bytes[113] > 1 or !std.mem.allEqual(u8, bytes[114..128], 0)) return error.InvalidReceipt;
    const kind = std.enums.fromInt(image.Kind, bytes[112]) orelse return error.InvalidReceipt;
    if (bytes[113] == 0 and !std.mem.allEqual(u8, bytes[80..112], 0)) return error.InvalidReceipt;
    const r: Receipt = .{ .receipt_epoch = std.mem.readInt(u64, bytes[0..8], .little), .sequence = std.mem.readInt(u64, bytes[8..16], .little), .branch_id = std.mem.readInt(u64, bytes[16..24], .little), .head = std.mem.readInt(u64, bytes[24..32], .little), .kind = kind, .request_id = bytes[32..48].*, .request_hash = bytes[48..80].*, .logical_request_hash = if (bytes[113] == 1) bytes[80..112].* else null };
    try validateReceipt(r);
    return r;
}
fn rootState(root: disk.RootId) !epochs.State {
    const state: epochs.State = .{ .active = root.receipt_epoch, .floor = root.receipt_floor, .max_sealed = max_sealed };
    try epochs.validate(state);
    if (root.receipt_sequence_floor == 0 or root.receipt_sequence_floor - 1 > root.sequence) return error.InvalidReceiptRoot;
    return state;
}
/// Caller supplies the authoritative current selected root; historical views
/// cannot decide identity absence/replay. The caller checks the current authority.
pub fn lookupInto(view: *const disk.NativeReadView, current: disk.RootId, epoch: u64, id: [16]u8, output: []u8, counters: ?*disk.Counters) !?Receipt {
    const state = try rootState(current);
    if (epoch < state.floor) return error.ReceiptExpired;
    if (epoch > state.active) return error.FutureEpoch;
    if (!std.meta.eql(view.identity(), current)) return error.StaleAdmissionRoot;
    const key = identityKey(epoch, id);
    const bytes = (try view.getInto(&key, output, counters)) orelse return null;
    const r = try decode(bytes);
    if (r.receipt_epoch != epoch or !std.mem.eql(u8, &r.request_id, &id) or r.sequence < current.receipt_sequence_floor or r.sequence > current.sequence) return error.InvalidReceipt;
    return r;
}
/// Admit worst-case cumulative IO for both namespace scans and their point
/// cross-checks before any IO. Per-get budgets cannot multiply this allowance.
fn admitValidationManifest(descriptor: disk.Manifest, count: u64) !u64 {
    try descriptor.validate();
    var remaining = descriptor.records;
    var seek_pages: u64 = 0;
    while (remaining != 0) : (remaining >>= 1) seek_pages += 1;
    const slot_pages = try descriptor.limits.slotPages();
    const rows = try std.math.mul(u64, count, 2);
    // Include the first forbidden extra row in each malformed namespace.
    const scan_rows = try std.math.mul(u64, try std.math.add(u64, count, 1), 2);
    const scan_pages = try std.math.mul(u64, scan_rows, slot_pages);
    const point_pages = try std.math.mul(u64, rows, try std.math.add(u64, seek_pages, slot_pages + 1));
    const bounds_pages = try std.math.mul(u64, seek_pages, 4);
    const total_pages = try std.math.add(u64, try std.math.add(u64, scan_pages, point_pages), bounds_pages);
    const bytes = try std.math.mul(u64, total_pages, 4096);
    if (bytes > descriptor.limits.max_read_bytes) return error.ReceiptReadBudget;
    return bytes;
}
fn admitValidation(view: *const disk.NativeReadView, count: u64) !u64 {
    return try admitValidationManifest(.{ .root = view.physicalIdentity(), .records = view.recordCount(), .file_bytes = view.fileBytes(), .limits = view.limits() }, count);
}
/// Validated physical geometry only; no I/O, reservation or admission authority.
pub fn validationReadQuoteManifest(descriptor: disk.Manifest, count: u64) !u64 {
    return try admitValidationManifest(descriptor, count);
}
/// Pure conservative quote only; the caller owns cumulative pre-admission.
/// This does not dispatch I/O, reserve capacity or grant root admission.
pub fn validationReadQuote(view: *const disk.NativeReadView, count: u64) !u64 {
    return try admitValidation(view, count);
}
/// Streams a bijection: every dense sequence row has one identical identity
/// row, and every identity row points back to that sequence row. No RAM table.
pub fn validate(view: *const disk.NativeReadView, receipt_cap: u64, counters: ?*disk.Counters, work: ?*Work) !void {
    const root = view.identity();
    const state = try rootState(root);
    const count = root.sequence - (root.receipt_sequence_floor - 1);
    if (receipt_cap == 0 or count > receipt_cap) return error.ReceiptCapacity;
    const admitted = try admitValidation(view, count);
    if (work) |w| w.admitted_read_bytes = admitted;
    var keys: [256]u8 = undefined;
    var bytes: [encoded_size]u8 = undefined;
    var checked: [encoded_size]u8 = undefined;
    var seq = try view.rangeObserved(.{ .lower = &.{2}, .upper = &.{3} }, counters);
    var seq_live = true;
    defer if (seq_live) seq.deinit();
    var visited: u64 = 0;
    var previous_epoch = state.floor;
    while (try seq.nextInto(&keys, &bytes, counters)) |entry| {
        if (visited == count or entry.key.len != 9) return error.InvalidReceipt;
        const r = try decode(entry.value);
        const expected = sequenceKey(root.receipt_sequence_floor + visited);
        if (!std.mem.eql(u8, entry.key, &expected) or r.sequence != root.receipt_sequence_floor + visited or r.receipt_epoch < previous_epoch or r.receipt_epoch > state.active) return error.InvalidReceipt;
        previous_epoch = r.receipt_epoch;
        const id_key = identityKey(r.receipt_epoch, r.request_id);
        if (work) |w| w.point_checks += 1;
        const matching = (try view.getInto(&id_key, &checked, counters)) orelse return error.InvalidReceipt;
        if (!std.mem.eql(u8, entry.value, matching)) return error.InvalidReceipt;
        visited += 1;
        if (work) |w| w.sequence_rows += 1;
    }
    if (visited != count) return error.InvalidReceipt;
    seq.deinit();
    seq_live = false;
    var ids = try view.rangeObserved(.{ .lower = &.{3}, .upper = &.{4} }, counters);
    defer ids.deinit();
    visited = 0;
    while (try ids.nextInto(&keys, &bytes, counters)) |entry| {
        if (visited == count or entry.key.len != 25) return error.InvalidReceipt;
        const r = try decode(entry.value);
        const expected = identityKey(r.receipt_epoch, r.request_id);
        if (!std.mem.eql(u8, entry.key, &expected) or r.receipt_epoch < state.floor or r.receipt_epoch > state.active or r.sequence < root.receipt_sequence_floor or r.sequence > root.sequence) return error.InvalidReceipt;
        const seq_key = sequenceKey(r.sequence);
        if (work) |w| w.point_checks += 1;
        const matching = (try view.getInto(&seq_key, &checked, counters)) orelse return error.InvalidReceipt;
        if (!std.mem.eql(u8, entry.value, matching)) return error.InvalidReceipt;
        visited += 1;
        if (work) |w| w.identity_rows += 1;
    }
    if (visited != count) return error.InvalidReceipt;
}
