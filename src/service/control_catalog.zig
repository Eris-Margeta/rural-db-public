//! Strict combined control admission. Caller arena owns decoded Sky strings.
const std = @import("std");
const sky = @import("../sky/catalog.zig");
const consent = @import("../intent/consent.zig");
const proposals = @import("../intent/proposals.zig");
const wallet = @import("../economy/records.zig");
const work = @import("../work/records.zig");
const records = @import("../intent/records.zig");
const state = @import("../engine/state.zig");
const execute = @import("../query/execute.zig");
pub const work_marker = "rural.service-profile/6";
pub const proposal_marker = "rural.service-profile/5";
pub const wallet_marker = "rural.service-profile/4";
pub const intent_marker = "rural.service-profile/3";
pub const intent_key = "control/intent";
pub const intent_value = "rural.intent-fixtures/1";
pub const shared_scope = consent.shared_scope;
pub const isFixture = consent.isFixture;
pub const Catalog = struct { sky: sky.Catalog, intent_enabled: bool = false, wallet_enabled: bool = false, proposals_enabled: bool = false, work_enabled: bool = false };
pub fn load(a: std.mem.Allocator, snapshot: *const state.Snapshot, budget: ?execute.Budget) !Catalog {
    const marker = snapshot.get("control/profile") orelse return error.InvalidCatalog;
    const has_work = std.mem.eql(u8, marker, work_marker);
    const has_proposals = has_work or std.mem.eql(u8, marker, proposal_marker);
    const has_wallet = has_proposals or std.mem.eql(u8, marker, wallet_marker);
    if (!has_wallet and !std.mem.eql(u8, marker, intent_marker)) return .{ .sky = try sky.load(a, snapshot, budget) };
    if (snapshot.count() > maxEntries(snapshot)) return error.InvalidCatalog;
    const activation = snapshot.get(intent_key) orelse return error.InvalidCatalog;
    if (!std.mem.eql(u8, activation, intent_value)) return error.InvalidCatalog;
    if (has_wallet) _ = try wallet.decode(a, snapshot.get(wallet.key) orelse return error.InvalidCatalog);
    if (has_work) _ = try work.decode(a, snapshot.get(work.key) orelse return error.InvalidCatalog);
    var result: Catalog = .{ .sky = .{ .profile_version = if (has_work) 6 else if (has_proposals) 5 else if (has_wallet) 4 else 3 }, .intent_enabled = true, .wallet_enabled = has_wallet, .proposals_enabled = has_proposals, .work_enabled = has_work };
    var mandates: usize = 0;
    var it = snapshot.iterator();
    defer it.deinit();
    while (it.next()) |entry| {
        try sky.checkpoint(budget);
        if (std.mem.eql(u8, entry.key, "control/profile") or std.mem.eql(u8, entry.key, intent_key)) continue;
        if (has_wallet and std.mem.eql(u8, entry.key, wallet.key)) continue;
        if (has_work and std.mem.eql(u8, entry.key, work.key)) continue;
        if (has_proposals and (std.mem.startsWith(u8, entry.key, "control/proposal/") or std.mem.startsWith(u8, entry.key, "control/task/"))) continue;
        if (std.mem.startsWith(u8, entry.key, "control/mandate/")) {
            mandates += 1;
            if (mandates > 64) return error.InvalidCatalog;
            const record = consent.decodeCatalog(a, entry.value) catch |err| switch (err) {
                error.OutOfMemory, error.UnsupportedIntentFormat => return err,
                else => return error.InvalidCatalog,
            };
            if (!has_proposals and std.mem.eql(u8, record.value.permitted_actions, "local_task_create")) return error.InvalidCatalog;
            if (!std.mem.eql(u8, entry.key, try records.mandateKey(a, record.id))) return error.InvalidCatalog;
        } else try sky.addRecord(a, &result.sky, entry.key, entry.value);
    }
    if (has_proposals) try proposals.validateCatalog(a, snapshot);
    return result;
}

pub fn maxEntries(snapshot: *const state.Snapshot) usize {
    const marker = snapshot.get("control/profile") orelse "";
    if (std.mem.eql(u8, marker, state.profile_marker)) return 1;
    if (std.mem.eql(u8, marker, "rural.service-profile/2")) return 1 + sky.sources.max_sources + sky.metrics.max_definitions;
    return if (std.mem.eql(u8, marker, work_marker)) 324 else if (std.mem.eql(u8, marker, proposal_marker)) 323 else if (std.mem.eql(u8, marker, wallet_marker)) 195 else 194;
}
