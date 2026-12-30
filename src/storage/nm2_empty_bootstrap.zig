//! Pure empty NM2 seed and facts checks. No owner, IO, or profile activation.
const std = @import("std");
const codec = @import("nm2_catalog_codec.zig");
const audit = @import("nm2_catalog_audit.zig");
pub const RootId = codec.RootId;
pub const Seed = struct { summary: [codec.summary_size]u8, main: [codec.branch_size]u8 };

fn validateRoot(root: RootId) !void {
    if (root.generation != 1 or root.branch_id != 1 or root.head != 0 or root.sequence != 0 or
        root.receipt_epoch != 1 or root.receipt_floor != 1 or root.receipt_sequence_floor != 1 or
        std.mem.allEqual(u8, &root.store_id, 0) or std.mem.allEqual(u8, &root.incarnation, 0))
        return error.UnsupportedBootstrapRoot;
}
/// Fixed owned bytes. The caller supplies their physical writer custody.
pub fn seed(root: RootId) !Seed {
    try validateRoot(root);
    return .{ .summary = try codec.encodeSummary(.{}), .main = try codec.encodeBranch(.{ .id = 1 }) };
}
/// Facts must come from the owner's completed literal audit of this exact root.
/// This pure check cannot establish that provenance or grant admission itself.
pub fn verify(root: RootId, rows: Seed, facts: audit.Facts) !void {
    try validateRoot(root);
    const summary = try codec.decodeSummary(&rows.summary, root, 0, 1);
    const main = try codec.decodeBranch(&codec.branchKey(1), &rows.main);
    if (!std.meta.eql(summary, codec.Summary{}) or !std.meta.eql(main, codec.BranchRow{ .id = 1 }) or
        !std.meta.eql(facts.physical_root, root) or facts.records != 2 or facts.data_records != 0 or
        facts.receipt_count != 0 or facts.branch_count != 1 or facts.history_rows != 0)
        return error.InvalidEmptyBootstrap;
}
