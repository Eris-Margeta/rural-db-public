//! Bounded reconstruction from a borrowed, completely validated journal capture.
//! Historical roots confer no current authority and own no live database handle.
const std = @import("std");
const state = @import("state.zig");
const journal = @import("../storage/journal.zig");
const intent = @import("intent_codec.zig");
pub const Budget = struct { context: ?*anyopaque = null, checkpoint: *const fn (?*anyopaque) anyerror!void };
pub const Limits = struct { state: state.Limits = .{}, max_frames: usize = 10000, budget: ?Budget = null };
fn check(budget: ?Budget) !void {
    if (budget) |b| try b.checkpoint(b.context);
}
// The receipt and result tables share one cap. One receipt per transaction and
// at most one side slot per mutation suffice; forks inherit slot floors without
// copying side slots. Saturation keeps this sizing pass within the caller cap.
fn prefixCapacity(allocator: std.mem.Allocator, replay: *const journal.Replay, head: u64, limits: Limits) !usize {
    var cursor = replay.*;
    cursor.position = replay.header_size;
    var transactions: usize = 0;
    var mutations: usize = 0;
    var sequence: u64 = 0;
    while (sequence < head and transactions < limits.max_frames) {
        try check(limits.budget);
        // Replay owns corruption/semantic refusal ordering: a later malformed
        // frame must not supersede an earlier command refusal in this scan.
        const frame = (cursor.next() catch break) orelse break;
        if (frame.kind != .transaction) break;
        var decoded = intent.decode(allocator, frame.payload, .{
            .max_encoded_bytes = replay.max_payload,
            .max_mutations = limits.state.max_mutations,
            .max_key_bytes = limits.state.max_key_bytes,
            .max_value_bytes = limits.state.max_value_bytes,
        }) catch |err| switch (err) {
            // Allocation failure is not malformed input; retrying after an OOM
            // could succeed with an underestimated table under a fault allocator.
            error.OutOfMemory => return err,
            else => break,
        };
        defer decoded.deinit();
        transactions += 1;
        switch (decoded.request.command) {
            .batch => |batch| mutations = @min(limits.state.max_receipts, mutations +| batch.mutations.len),
            else => {},
        }
        sequence = frame.sequence;
    }
    return @min(limits.state.max_receipts, @max(transactions, mutations));
}
pub fn snapshotAt(allocator: std.mem.Allocator, replay: *const journal.Replay, branch_id: u64, head: u64, limits: Limits) !state.Snapshot {
    try check(limits.budget);
    if (limits.max_frames == 0) return error.InvalidLimits;
    if (head > replay.last_sequence) return error.HistoricalHeadUnavailable;
    if (head == 0 and branch_id != state.main_branch) return error.HistoricalHeadUnavailable;
    // Validate the original limits before narrowing; an invalid cap cannot
    // become valid merely because the requested prefix is small or empty.
    if (limits.state.max_branches == 0 or limits.state.max_receipts > std.math.maxInt(u32)) return error.InvalidLimits;
    var reconstruction = limits.state;
    reconstruction.max_receipts = try prefixCapacity(allocator, replay, head, limits);
    var engine = try state.Engine.init(allocator, reconstruction);
    defer engine.deinit();
    var cursor = replay.*;
    cursor.position = replay.header_size;
    var frames: usize = 0;
    while (engine.lastSequence() < head) {
        try check(limits.budget);
        if (frames == limits.max_frames) return error.HistoryFrameLimit;
        const frame = try cursor.next() orelse return error.HistoricalHeadUnavailable;
        if (frame.kind != .transaction) return error.UnsupportedDurableRecord;
        var decoded = try intent.decode(allocator, frame.payload, .{ .max_encoded_bytes = replay.max_payload, .max_mutations = limits.state.max_mutations, .max_key_bytes = limits.state.max_key_bytes, .max_value_bytes = limits.state.max_value_bytes });
        defer decoded.deinit();
        _ = try engine.replayDurable(frame.sequence, decoded.request);
        frames += 1;
    }
    var snapshot = try engine.snapshot(branch_id);
    errdefer snapshot.deinit();
    if (snapshot.head != head) return error.HistoricalHeadUnavailable;
    try check(limits.budget);
    return snapshot;
}
