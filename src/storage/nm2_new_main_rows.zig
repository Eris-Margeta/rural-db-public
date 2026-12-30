//! Plain actual-row checks only; owner custody, admission and full audit remain separate.
const std = @import("std");
const state = @import("../engine/state.zig");
const catalog = @import("nm2_catalog_codec.zig");
const ledger = @import("paged_receipts.zig");
const history = @import("paged_history.zig");
pub const Prefix = struct {
    old_root: catalog.RootId,
    new_root: catalog.RootId,
    context: state.Context,
    old_main: catalog.BranchRow,
    old_data_records: u64,
    old_receipt_count: u64,
    old_record_count: u64,
    after_data_records: u64,
    new_record_count: u64,
    history_count: usize,
};
pub const RawRows = struct { summary: []const u8, main: []const u8, sequence_receipt: []const u8, identity_receipt: []const u8, canonical: []const u8 };
pub const Facts = struct { sequence: u64, data_records: u64, receipt_count: u64, records: u64 };
fn require(ok: bool) !void {
    if (!ok) return error.InvalidMainSuccessor;
}
fn rootProfile(root: catalog.RootId) !void {
    try require(root.branch_id == 1 and root.sequence <= 15 and root.head == root.sequence and root.generation != 0 and
        root.receipt_epoch == 1 and root.receipt_floor == 1 and root.receipt_sequence_floor == 1 and
        !std.mem.allEqual(u8, &root.store_id, 0) and !std.mem.allEqual(u8, &root.incarnation, 0));
}
fn sameRequest(a: state.Request, b: state.Request) bool {
    if (a.receipt_epoch != b.receipt_epoch or !std.meta.eql(a.context, b.context) or
        !std.meta.eql(a.request_id, b.request_id) or !std.meta.eql(a.request_hash, b.request_hash) or
        !std.meta.eql(a.logical_request_hash, b.logical_request_hash) or
        a.command != .batch or b.command != .batch) return false;
    const x = a.command.batch;
    const y = b.command.batch;
    if (x.branch_id != y.branch_id or x.expected_head != y.expected_head or x.mutations.len != y.mutations.len) return false;
    for (x.mutations, y.mutations) |left, right| {
        if (std.meta.activeTag(left) != std.meta.activeTag(right)) return false;
        switch (left) {
            .put, .create => |entry| {
                const other = switch (right) {
                    .put, .create => |v| v,
                    else => unreachable,
                };
                if (!std.mem.eql(u8, entry.key, other.key) or !std.mem.eql(u8, entry.value, other.value)) return false;
            },
            .delete => |key| if (!std.mem.eql(u8, key, right.delete)) return false,
        }
    }
    return true;
}
/// Slices are borrowed synchronously; decoded mutation storage is always freed.
/// Plain Prefix/Facts do not prove selected-root custody or grant admission.
/// Checked sequence+1/kind/main equality is the bounded one-main timeline step;
/// this does not reconstruct historical fork/drop timelines.
pub fn validateDecodedRows(a: std.mem.Allocator, request: state.Request, expected: ledger.Receipt, prefix: Prefix, rows: RawRows) !Facts {
    const old = prefix.old_root;
    const new = prefix.new_root;
    try require(prefix.history_count == try history.chunkCount(rows.canonical.len));
    try rootProfile(old);
    try rootProfile(new);
    try require(std.meta.eql(old.store_id, new.store_id) and std.meta.eql(old.incarnation, new.incarnation) and
        new.sequence == try std.math.add(u64, old.sequence, 1) and
        new.generation == try std.math.add(u64, old.generation, 1));
    try require(prefix.history_count >= 1 and prefix.history_count <= history.max_chunks and
        prefix.context.authorization_epoch == 1 and prefix.context.catalog_version == 1 and
        prefix.old_receipt_count == old.sequence and prefix.old_main.id == 1 and
        prefix.old_main.parent == 0 and prefix.old_main.base_head == 0 and prefix.old_main.created == 0 and
        !prefix.old_main.deleted and prefix.old_main.head == old.head and prefix.old_main.records == prefix.old_data_records);
    try require(request.command == .batch and request.command.batch.branch_id == 1 and
        request.command.batch.expected_head == old.head and std.meta.eql(request.context, prefix.context) and
        expected.kind == .batch and expected.branch_id == 1 and expected.head == new.head and
        expected.sequence == new.sequence and expected.receipt_epoch == 1);
    const summary = try catalog.decodeSummary(rows.summary, new, 15, 1);
    const main = try catalog.decodeBranch(&catalog.branchKey(1), rows.main);
    try require(std.meta.eql(summary.context, prefix.context) and summary.branch_count == 1 and
        summary.data_records == prefix.after_data_records and summary.receipt_count == try std.math.add(u64, prefix.old_receipt_count, 1) and
        main.id == 1 and main.parent == 0 and main.base_head == 0 and main.created == 0 and !main.deleted and
        main.head == new.head and main.records == prefix.after_data_records);
    var records = prefix.old_record_count;
    if (prefix.after_data_records >= prefix.old_data_records)
        records = try std.math.add(u64, records, prefix.after_data_records - prefix.old_data_records)
    else
        records = try std.math.sub(u64, records, prefix.old_data_records - prefix.after_data_records);
    records = try std.math.add(u64, records, try std.math.add(u64, 2, @intCast(prefix.history_count)));
    try require(records == prefix.new_record_count);
    const sequence = try ledger.decode(rows.sequence_receipt);
    const identity = try ledger.decode(rows.identity_receipt);
    try require(std.mem.eql(u8, rows.sequence_receipt, rows.identity_receipt) and
        std.meta.eql(sequence, expected) and std.meta.eql(identity, expected));
    var decoded = try history.decodeValidated(a, rows.canonical, sequence);
    defer decoded.deinit();
    try require(sameRequest(request, decoded.request));
    return .{ .sequence = new.sequence, .data_records = summary.data_records, .receipt_count = summary.receipt_count, .records = records };
}
