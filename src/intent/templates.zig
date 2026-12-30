//! Deterministic, local templates. They make proposals; callers authorize effects.

const std = @import("std");
const compass = @import("compass.zig");
const mandate = @import("mandate.zig");

pub const Summary = struct {
    active_priorities: usize,
    signals: usize,
    unknown_signals: usize,
    observations: usize,
    inferences: usize,
};
pub const Plan = struct { name: []const u8, cost: []const u8, benefit: []const u8, unknown: []const u8 };
pub const Comparison = Plan;
pub const Proposal = struct { action: []const u8, rationale: []const u8, compass_revision: u64, accepted: bool = false };

pub fn summarize(scope: *const compass.Compass) Summary {
    var unknown: usize = 0;
    var observations: usize = 0;
    var inferences: usize = 0;
    for (scope.signals[0..scope.signal_count]) |signal| {
        switch (signal.kind) {
            .observation => observations += 1,
            .inference => inferences += 1,
        }
        if (signal.value == .unmeasured) unknown += 1;
    }
    var active: usize = 0;
    if (scope.state == .active) {
        for (scope.priorities[0..scope.priority_count]) |priority| if (!priority.retired) {
            active += 1;
        };
    }
    return .{
        .active_priorities = active,
        .signals = scope.signal_count,
        .unknown_signals = unknown,
        .observations = observations,
        .inferences = inferences,
    };
}

/// Deliberately returns declared dimensions separately; it never scores a plan.
pub fn compare(left: Plan, right: Plan) ![2]Plan {
    for ([_]Plan{ left, right }) |plan| {
        inline for (.{ "name", "cost", "benefit", "unknown" }) |field| {
            const text = @field(plan, field);
            if (text.len == 0 or text.len > (if (comptime std.mem.eql(u8, field, "name")) @as(usize, 160) else 4096) or !std.unicode.utf8ValidateSlice(text)) return error.InvalidPlan;
        }
    }
    return .{ left, right };
}

pub fn prepare(action: []const u8, rationale: []const u8, current: *const compass.Compass) !Proposal {
    if (action.len == 0 or rationale.len == 0 or current.state != .active) return error.InvalidProposal;
    return .{ .action = action, .rationale = rationale, .compass_revision = current.revision };
}

pub fn accept(proposal: *Proposal, permission: *const mandate.Mandate, current: *const compass.Compass, now_ms: u64) !void {
    if (proposal.accepted) return error.ProposalAlreadyAccepted;
    if (!permission.permits(current, proposal.action, now_ms) or proposal.compass_revision != current.revision) return error.ProposalUnauthorized;
    proposal.accepted = true;
}
