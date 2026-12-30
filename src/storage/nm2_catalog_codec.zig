//! Pure codec prerequisite for a separately admitted clear NM2 catalog profile.
//! This module does not activate that profile or establish catalog/page custody.
const std = @import("std");
const state = @import("../engine/state.zig");
pub const RootId = @import("paged_manifest.zig").RootId;
pub const summary_version: u32 = 2;
pub const branch_version: u8 = '2';
pub const summary_size = 256;
pub const branch_size = 64;
pub const max_branches = 128;

pub const Summary = struct {
    context: state.Context = .{ .authorization_epoch = 1, .catalog_version = 1 },
    data_records: u64 = 0,
    receipt_count: u64 = 0,
    branch_count: u64 = 1,

    fn validateCounts(self: Summary) !void {
        if (self.context.authorization_epoch != 1 or self.context.catalog_version != 1)
            return error.UnsupportedCatalogProfile;
        if (self.receipt_count > 128 or self.branch_count == 0 or self.branch_count > max_branches or
            self.branch_count > try std.math.add(u64, self.receipt_count, 1)) return error.InvalidMetadata;
    }
    fn validate(self: Summary, root: RootId, receipt_cap: u64, branch_cap: u64) !void {
        try self.validateCounts();
        if (root.receipt_epoch != 1 or root.receipt_floor != 1 or root.receipt_sequence_floor != 1)
            return error.UnsupportedCatalogProfile;
        if (root.branch_id != 1 or root.head > root.sequence or self.receipt_count != root.sequence or
            self.receipt_count > receipt_cap) return error.InvalidMetadata;
        if (self.branch_count > branch_cap) return error.CatalogCapacity;
    }
};

pub fn encodeSummary(value: Summary) ![summary_size]u8 {
    try value.validateCounts();
    var out: [summary_size]u8 = @splat(0);
    @memcpy(out[0..8], "RURALNM2");
    std.mem.writeInt(u32, out[8..12], summary_version, .little);
    const words = [_]u64{ value.context.authorization_epoch, value.context.catalog_version, value.data_records, value.receipt_count, value.branch_count };
    for (words, 0..) |word, i| std.mem.writeInt(u64, out[16 + i * 8 ..][0..8], word, .little);
    std.crypto.hash.sha2.Sha256.hash(out[0..224], out[224..256], .{});
    return out;
}

pub fn decodeSummary(bytes: []const u8, root: RootId, receipt_cap: u64, branch_cap: u64) !Summary {
    if (bytes.len != summary_size or !std.mem.eql(u8, bytes[0..8], "RURALNM2")) return error.UnsupportedFormat;
    if (std.mem.readInt(u32, bytes[8..12], .little) != summary_version) return error.UnsupportedCatalogVersion;
    if (!std.mem.allEqual(u8, bytes[12..16], 0) or !std.mem.allEqual(u8, bytes[56..224], 0))
        return error.InvalidMetadata;
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes[0..224], &digest, .{});
    if (!std.mem.eql(u8, &digest, bytes[224..256])) return error.InvalidMetadata;
    const value: Summary = .{
        .context = .{ .authorization_epoch = std.mem.readInt(u64, bytes[16..24], .little), .catalog_version = std.mem.readInt(u64, bytes[24..32], .little) },
        .data_records = std.mem.readInt(u64, bytes[32..40], .little),
        .receipt_count = std.mem.readInt(u64, bytes[40..48], .little),
        .branch_count = std.mem.readInt(u64, bytes[48..56], .little),
    };
    try value.validate(root, receipt_cap, branch_cap);
    return value;
}

/// Standalone row value; mapping to a backend owner is a separate integration.
pub const BranchRow = struct {
    id: u64,
    parent: u64 = 0,
    base_head: u64 = 0,
    created: u64 = 0,
    head: u64 = 0,
    records: u64 = 0,
    deleted: bool = false,
};
pub fn branchKey(id: u64) [9]u8 {
    var key: [9]u8 = undefined;
    key[0] = 6;
    std.mem.writeInt(u64, key[1..9], id, .big);
    return key;
}
fn validateBranch(branch: BranchRow) !void {
    if (branch.id == 0 or branch.created > branch.head or (branch.deleted and branch.records != 0))
        return error.InvalidMetadata;
    if (branch.id == 1) {
        if (branch.parent != 0 or branch.base_head != 0 or branch.created != 0 or
            (branch.head == 0 and branch.records != 0)) return error.InvalidMetadata;
    } else if (branch.parent == 0 or branch.parent == branch.id or branch.created == 0 or
        branch.base_head >= branch.created) return error.InvalidMetadata;
}
pub fn encodeBranch(branch: BranchRow) ![branch_size]u8 {
    try validateBranch(branch);
    var out: [branch_size]u8 = @splat(0);
    @memcpy(out[0..7], "RURALBR");
    out[7] = branch_version;
    const words = [_]u64{ branch.id, branch.parent, branch.base_head, branch.created, branch.head, branch.records };
    for (words, 0..) |word, i| std.mem.writeInt(u64, out[8 + i * 8 ..][0..8], word, .little);
    out[56] = @intFromBool(branch.deleted);
    return out;
}
pub fn decodeBranch(key: []const u8, bytes: []const u8) !BranchRow {
    if (key.len != 9 or key[0] != 6 or bytes.len != branch_size or !std.mem.eql(u8, bytes[0..7], "RURALBR"))
        return error.InvalidMetadata;
    if (bytes[7] != branch_version) return error.UnsupportedCatalogVersion;
    if (bytes[56] > 1 or !std.mem.allEqual(u8, bytes[57..64], 0)) return error.InvalidMetadata;
    const branch: BranchRow = .{ .id = std.mem.readInt(u64, bytes[8..16], .little), .parent = std.mem.readInt(u64, bytes[16..24], .little), .base_head = std.mem.readInt(u64, bytes[24..32], .little), .created = std.mem.readInt(u64, bytes[32..40], .little), .head = std.mem.readInt(u64, bytes[40..48], .little), .records = std.mem.readInt(u64, bytes[48..56], .little), .deleted = bytes[56] == 1 };
    if (branch.id != std.mem.readInt(u64, key[1..9], .big)) return error.InvalidMetadata;
    try validateBranch(branch);
    return branch;
}
