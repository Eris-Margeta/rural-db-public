//! Evidence adapter for the journaled RUR1 writer. Exclusive LOCK covers
//! only the current open. Across process lives the embedding supervisor
//! must independently attest ownership, rollback prevention and continuity.
const std = @import("std");
const engine = @import("legacy_engine.zig");
const append = @import("legacy_append.zig");
const swap = @import("legacy_swap.zig");
const recovery = @import("request_recovery.zig");
const journal = @import("request_journal.zig");
const abi = @import("../grove_abi.zig").legacy_server;

/// Read under the same exclusive turn as placement and append. No pending
/// soft row may occupy the next durable position. Recovery of a different
/// client's doubtful result is independent of this present-tense predicate.
pub fn vacant(ctx: *anyopaque, row: journal.Row) !void {
    const writer: *engine.Engine = @ptrCast(@alignCast(ctx));
    var durable: u64 = undefined;
    var head: u64 = undefined;
    if (abi.logDurable(writer, row.node.ptr, row.node.len, &durable) != 0 or
        abi.logHead(writer, row.node.ptr, row.node.len, &head) != 0 or
        head != durable or row.sequence == 0 or row.sequence - 1 != durable) return error.PlaceDiffers;
}

pub const Custody = struct {
    context: *anyopaque,
    /// Never infer continuity from current content or a newly acquired LOCK.
    verify: *const fn (*anyopaque, journal.Id, journal.Number, journal.Digest) anyerror!recovery.Custody,
};

pub const Witness = struct {
    a: std.mem.Allocator,
    writer: *engine.Engine,
    prior: ?Custody = null,
    recovering: bool = false,
    current: ?[]u8 = null,

    pub fn clear(self: *Witness) void {
        if (self.current) |raw| self.a.free(raw);
        self.current = null;
    }

    pub fn evidence(self: *Witness) recovery.Evidence {
        return .{ .context = self, .receipt = readRow, .swapValues = readSwap };
    }

    fn custody(self: *Witness, record: anytype) !recovery.Custody {
        if (!self.recovering) return .continuous;
        const prior = self.prior orelse return .unknown;
        return prior.verify(prior.context, engine.identity(self.writer), .{ .id = record.id, .number = record.number }, record.digest);
    }

    fn readRow(ctx: *anyopaque, row: journal.Row) !recovery.RowEvidence {
        const self: *Witness = @ptrCast(@alignCast(ctx));
        self.clear();
        const kind = try self.custody(row);
        if (kind != .continuous) return .{ .custody = kind };
        const found = append.receipt(self.a, self.writer, row) catch |err| switch (err) {
            error.ReceiptMismatch => return .{ .custody = .foreign },
            else => return err,
        };
        const raw = found orelse return .{ .custody = .continuous };
        self.current = raw;
        return .{ .custody = .continuous, .receipt = .{ .hash = row.hash, .bytes = raw } };
    }

    fn readSwap(ctx: *anyopaque, operation: journal.SwapBegins, dest: []?journal.Hash) !recovery.Custody {
        const self: *Witness = @ptrCast(@alignCast(ctx));
        const kind = try self.custody(operation);
        if (kind != .continuous) return kind;
        try swap.values(self.writer, operation, dest);
        return .continuous;
    }
};
