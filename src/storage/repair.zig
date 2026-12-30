//! Single-unit offline transaction repair. The host chooses the exact cut
//! independently, fences the physical region and durably advances its copy
//! revision BEFORE calling restore. Only the repair path replaces evidence.
const std = @import("std");
const Io = std.Io;
const directory = @import("transaction_directory.zig");
const slots = @import("transaction_slots.zig");
const recovery = @import("transaction_recovery.zig");
const physical = @import("repair_file.zig");
const loose = @import("transaction_loose.zig");
pub const Target = @import("repair_target.zig").Target;
pub const Kind = @import("repair_target.zig").Kind;
pub const Result = physical.Result;
pub const Step = physical.Step;
pub const Hook = physical.Hook;

/// This is a trusted host interface, never a request from a peer. Under the
/// same host guard, confirm the authority, exact cut, class, type, generation,
/// copy revision, deletion floor and independent source evidence every time.
pub const Policy = struct {
    context: *anyopaque,
    allow: *const fn (*anyopaque, Target) bool,

    fn check(self: Policy, target: Target) !void {
        if (!self.allow(self.context, target)) return error.Unauthorized;
    }
};

pub const Report = struct {
    replay_visits: u64 = 0,
    replay_bytes: u64 = 0,
    reached: bool = false,
    rename_attempted: bool = false,
    published: bool = false,
    complete: bool = false,
};

pub const Options = struct {
    max_proposal: u64 = 256 << 20,
    max_damaged: u64 = 256 << 20,
    max_replay_visits: u64 = 4 << 20,
    max_replay_bytes: u64 = 64 << 30,
    report: ?*Report = null,
    /// Instrumentation for interruption tests. Cannot authorize a repair.
    hook: ?Hook = null,
};

const Gate = struct {
    policy: Policy,
    target: Target,
    hook: ?Hook,
    report: *Report,

    fn visit(context: *anyopaque, step: Step) !void {
        const self: *Gate = @ptrCast(@alignCast(context));
        if (step == .rename) self.report.published = true;
        if (self.hook) |hook| try hook.visit(hook.context, step);
        if (step == .file_sync) {
            try self.policy.check(self.target);
            self.report.rename_attempted = true;
        }
    }
};

/// Replay until the first dependency on this exact address. This refuses an
/// unrelated valid object, even if a buggy host approved its placement. If
/// replay stalls on another dependency first, that one must be repaired first.
fn requireDependency(a: std.mem.Allocator, dir: *directory.Directory, config: directory.Config, meter: *loose.Meter) !void {
    const cut = recovery.recover(a, dir, config) catch |err| {
        if (meter.exhausted) return error.OverBudget;
        if (meter.reached) return;
        return err;
    };
    defer a.free(cut.rows);
    return error.Unreferenced;
}

/// Bytes must remain immutable until return. No new generation is published.
/// An error after a rename can leave the correct replacement on disk. Keep
/// the fence, resolve the selected cut and retry with fresh authorization.
/// Success covers local replay only and never confers a custody receipt.
pub fn restore(
    a: std.mem.Allocator,
    io: Io,
    parent: Io.Dir,
    leaf: []const u8,
    config: directory.Config,
    target: Target,
    bytes: []const u8,
    policy: Policy,
    options: Options,
) !Result {
    var local: Report = .{};
    const report = options.report orelse &local;
    report.* = .{};
    // Quarantine and replacement need a separate recovery allocation.
    if (config.space != null) return error.UnsupportedProfile;
    if (bytes.len > options.max_proposal) return error.OverBudget;
    if (!target.slot.scope.eql(config.scope) or target.slot.epoch != config.epoch or
        target.slot.generation < config.minimum_generation) return error.StaleTarget;
    try policy.check(target);
    var dir = try directory.open(a, io, parent, leaf, config);
    defer dir.close(io);
    if (!std.meta.eql(dir.slot, target.slot)) return error.StaleTarget;
    target.validate(bytes) catch return error.InvalidProposal;

    var meter: loose.Meter = .{
        .visits = options.max_replay_visits,
        .bytes = options.max_replay_bytes,
        .stop_at = target.address,
    };
    dir.data.options.transaction = .{ .meter = &meter };
    defer {
        dir.data.options.transaction = .{};
        report.replay_visits = options.max_replay_visits - meter.visits;
        report.replay_bytes = options.max_replay_bytes - meter.bytes;
    }
    try requireDependency(a, &dir, config, &meter);
    report.reached = true;
    meter.stop_at = null;
    if (meter.visits == 0 or meter.bytes < target.length) return error.OverBudget;
    try policy.check(target);
    var gate: Gate = .{ .target = target, .policy = policy, .hook = options.hook, .report = report };
    const result = physical.replace(io, dir.data.dir, target.address, bytes, options.max_damaged, .{
        .context = &gate,
        .visit = Gate.visit,
    }) catch |err| {
        if (report.rename_attempted) return error.OutcomeUnknown;
        return err;
    };

    const cut = recovery.recover(a, &dir, config) catch |err| {
        if (meter.exhausted) return error.OverBudget;
        return err;
    };
    defer a.free(cut.rows);
    try slots.confirm(io, dir.dir, target.slot);
    try policy.check(target);
    report.complete = true;
    return result;
}
