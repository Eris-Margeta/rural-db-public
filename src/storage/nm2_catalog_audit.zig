//! Read-only literal facts over an already admitted immutable physical view.
//! This prerequisite neither selects a profile nor grants publication authority.
const std = @import("std");
const disk = @import("paged_store.zig");
const codec = @import("nm2_catalog_codec.zig");
const history = @import("paged_history.zig");
const ledger = @import("paged_receipts.zig");
const state = @import("../engine/state.zig");

const Workspace = struct {
    branches: [128]codec.BranchRow,
    facts: [128]state.ReceiptTimelineBranch,
    timeline: [128]state.ReceiptTimelineCell,
    data: [128]u64,
    key: [256]u8,
    value: [8192]u8,
    canonical: [history.max_encoded]u8,
};
pub const Quote = struct { read_bytes: u64, workspace_bytes: usize, decode_peak_bytes: usize };
pub const Facts = struct {
    physical_root: disk.RootId,
    records: u64,
    data_records: u64,
    receipt_count: u64,
    branch_count: u64,
    history_rows: u64,
};

fn validateBinding(view: *const disk.NativeReadView, summary: codec.Summary) !void {
    if (!std.meta.eql(view.identity(), view.physicalIdentity())) return error.StaleAdmissionRoot;
    const encoded = try codec.encodeSummary(summary);
    _ = try codec.decodeSummary(&encoded, view.physicalIdentity(), 128, 128);
}
fn pointBoundManifest(descriptor: disk.Manifest) !u64 {
    var remaining = descriptor.records;
    var levels: u64 = 1;
    while (remaining != 0) : (remaining >>= 1) levels += 1;
    return std.math.mul(u64, try std.math.add(u64, levels, try descriptor.limits.slotPages()), 4096);
}
/// Prospective physical geometry only. Validates before arithmetic; this does
/// not bind an allocator/provider, reserve capacity or authorize publication.
pub fn quoteManifest(descriptor: disk.Manifest, summary: codec.Summary) !Quote {
    try descriptor.validate();
    const encoded = try codec.encodeSummary(summary);
    _ = try codec.decodeSummary(&encoded, descriptor.root, 128, 128);
    const point = try pointBoundManifest(descriptor);
    const scans = try std.math.mul(u64, 2, descriptor.file_bytes);
    const reads = try std.math.mul(u64, try std.math.mul(u64, 9, summary.receipt_count), point);
    const receipt_reads = try ledger.validationReadQuoteManifest(descriptor, summary.receipt_count);
    return .{ .read_bytes = try std.math.add(u64, point, try std.math.add(u64, scans, try std.math.add(u64, reads, receipt_reads))), .workspace_bytes = @sizeOf(Workspace), .decode_peak_bytes = try std.math.mul(usize, 8, @sizeOf(state.Mutation)) };
}
/// Pure conservative quote. The owner reserves the initial point allowance
/// before reading the summary, then the remainder before any audit scan.
pub fn quote(view: *const disk.NativeReadView, summary: codec.Summary) !Quote {
    try validateBinding(view, summary);
    return try quoteManifest(.{ .root = view.physicalIdentity(), .records = view.recordCount(), .file_bytes = view.fileBytes(), .limits = view.limits() }, summary);
}
fn branchIndex(branches: []const codec.BranchRow, id: u64) ?usize {
    for (branches, 0..) |branch, i| if (branch.id == id) return i;
    return null;
}
fn expectedHead(branches: []const codec.BranchRow, cells: []const state.ReceiptTimelineCell, id: u64, expected: u64) !void {
    const i = branchIndex(branches, id) orelse return error.InvalidCheckpoint;
    if (!cells[i].created or cells[i].deleted or cells[i].head == null or cells[i].head.? != expected)
        return error.InvalidCheckpoint;
}

/// INTERNAL trusted-owner dispatch only: caller has already reserved quote,
/// bound the view's counted provider and supplied its charged working allocator.
/// Caller retains the immutable view through return. Facts are not admission,
/// a certificate, a state replay, or permission to select/publish this root.
/// Synchronous internal borrow only. Rows expire before Workspace destruction;
/// neither receiver fields nor Facts confer admission/publication authority.
pub const CatalogReceiver = struct {
    context: *anyopaque,
    receive: *const fn (*anyopaque, Facts, []const codec.BranchRow) anyerror!void,
};
pub fn auditReserved(view: *const disk.NativeReadView, summary: codec.Summary, allocator: std.mem.Allocator) !Facts {
    return auditBody(view, summary, allocator, null);
}
pub fn auditCatalogReserved(view: *const disk.NativeReadView, summary: codec.Summary, allocator: std.mem.Allocator, receiver: CatalogReceiver) !Facts {
    return auditBody(view, summary, allocator, receiver);
}
fn auditBody(view: *const disk.NativeReadView, summary: codec.Summary, allocator: std.mem.Allocator, receiver: ?CatalogReceiver) !Facts {
    try validateBinding(view, summary);
    const w = try allocator.create(Workspace);
    defer allocator.destroy(w);
    w.data = @splat(0);
    const root = view.physicalIdentity();
    var branches: usize = 0;
    var metadata_rows: u64 = 0;
    var data_rows: u64 = 0;
    var receipt_rows: u64 = 0;
    var identity_rows: u64 = 0;
    var history_rows: u64 = 0;
    var next_sequence: u64 = 1;
    var next_ordinal: usize = 0;
    var chunk: ?history.ChunkShape = null;
    {
        var scan = try view.range(.{});
        defer scan.deinit();
        while (try scan.nextInto(&w.key, &w.value, null)) |entry| {
            switch (entry.key[0]) {
                1 => {
                    if (entry.key.len <= 9) return error.InvalidNamespace;
                    data_rows = try std.math.add(u64, data_rows, 1);
                },
                2 => {
                    if (entry.key.len != 9) return error.InvalidNamespace;
                    receipt_rows = try std.math.add(u64, receipt_rows, 1);
                },
                3 => {
                    if (entry.key.len != 25) return error.InvalidNamespace;
                    identity_rows = try std.math.add(u64, identity_rows, 1);
                },
                4 => {
                    if (entry.key.len != 1) return error.InvalidNamespace;
                    const actual = try codec.decodeSummary(entry.value, root, 128, 128);
                    if (!std.meta.eql(actual, summary)) return error.InvalidMetadata;
                    metadata_rows += 1;
                },
                5 => {
                    const shape = try history.validateChunkShape(entry.key, entry.value, root);
                    if (shape.sequence != next_sequence or shape.ordinal != next_ordinal) return error.InvalidHistory;
                    if (next_ordinal == 0) chunk = shape else {
                        const first = chunk orelse return error.InvalidHistory;
                        if (shape.total != first.total or shape.count != first.count or shape.epoch != first.epoch or
                            !std.mem.eql(u8, &shape.digest, &first.digest)) return error.InvalidHistory;
                    }
                    next_ordinal += 1;
                    if (next_ordinal == shape.count) {
                        next_sequence += 1;
                        next_ordinal = 0;
                        chunk = null;
                    }
                    history_rows = try std.math.add(u64, history_rows, 1);
                },
                6 => {
                    if (branches == 128) return error.CatalogCapacity;
                    const branch = try codec.decodeBranch(entry.key, entry.value);
                    if (branch.head > root.sequence or branch.created > root.sequence or
                        (branches != 0 and branch.id <= w.branches[branches - 1].id)) return error.InvalidMetadata;
                    w.branches[branches] = branch;
                    branches += 1;
                },
                else => return error.InvalidNamespace,
            }
        }
    }
    if (metadata_rows != 1 or branches != summary.branch_count or data_rows != summary.data_records or
        receipt_rows != summary.receipt_count or identity_rows != summary.receipt_count or
        next_sequence != summary.receipt_count + 1 or next_ordinal != 0) return error.InvalidMetadata;
    const rows = try std.math.add(u64, metadata_rows, try std.math.add(u64, data_rows, try std.math.add(u64, try std.math.add(u64, receipt_rows, identity_rows), try std.math.add(u64, branches, history_rows))));
    if (rows != view.recordCount() or w.branches[0].id != 1 or w.branches[0].deleted or
        w.branches[0].head != root.head) return error.InvalidMetadata;
    const catalog = w.branches[0..branches];
    for (catalog, w.facts[0..branches]) |branch, *fact| fact.* = .{ .id = branch.id, .parent_id = if (branch.parent == 0) null else branch.parent, .base_head = branch.base_head, .created_sequence = branch.created, .head = branch.head, .deleted = branch.deleted };
    const facts = w.facts[0..branches];
    const cells = w.timeline[0..branches];
    try state.initReceiptTimeline(facts, cells, 1);
    var sequence: u64 = 1;
    {
        var scan = try view.range(.{});
        defer scan.deinit();
        while (try scan.nextInto(&w.key, &w.value, null)) |entry| {
            if (entry.key[0] == 1) {
                const id = std.mem.readInt(u64, entry.key[1..9], .big);
                const i = branchIndex(catalog, id) orelse return error.InvalidNamespace;
                if (catalog[i].deleted) return error.InvalidNamespace;
                w.data[i] = try std.math.add(u64, w.data[i], 1);
            } else if (entry.key[0] == 2) {
                const receipt = try ledger.decode(entry.value);
                if (receipt.sequence != sequence or std.mem.readInt(u64, entry.key[1..9], .big) != sequence)
                    return error.InvalidReceipt;
                const payload = try history.readInto(view, receipt, &w.canonical, &w.value, null);
                var decoded = try history.decodeValidated(allocator, payload, receipt);
                defer decoded.deinit();
                try state.validateOwnerContext(summary.context, decoded.request.context);
                switch (decoded.request.command) {
                    .batch => |batch| try expectedHead(catalog, cells, batch.branch_id, batch.expected_head),
                    .drop => |drop| {
                        if (drop.branch_id == 1) return error.InvalidCheckpoint;
                        try expectedHead(catalog, cells, drop.branch_id, drop.expected_head);
                    },
                    .fork => |fork| {
                        const i = branchIndex(catalog, fork.target_branch_id) orelse return error.InvalidCheckpoint;
                        if (catalog[i].parent != fork.source_branch_id or catalog[i].base_head != fork.expected_source_head)
                            return error.InvalidCheckpoint;
                    },
                    else => return error.UnsupportedNativeOperation,
                }
                try state.stepReceiptTimeline(facts, cells, 1, receipt);
                sequence += 1;
            }
        }
    }
    if (sequence != summary.receipt_count + 1) return error.InvalidReceipt;
    try state.finishReceiptTimeline(facts, cells);
    for (catalog, w.data[0..branches]) |branch, count| if (branch.records != count) return error.InvalidMetadata;
    try ledger.validate(view, 128, null, null);
    const result: Facts = .{ .physical_root = root, .records = rows, .data_records = data_rows, .receipt_count = receipt_rows, .branch_count = branches, .history_rows = history_rows };
    if (receiver) |consumer| try consumer.receive(consumer.context, result, catalog);
    return result;
}
