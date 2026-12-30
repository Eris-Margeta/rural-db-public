//! The first transaction profile retains every decision. Validate the entire
//! authoritative cut in ascending generation order, without writing any page.
//! A live certified keeper can supply the fully verified initial state.
const std = @import("std");
const t = @import("transaction_types.zig");
const r = @import("transaction_records.zig");
const bal = @import("transaction_balances.zig");
const state = @import("transaction_state.zig");
const directory = @import("transaction_directory.zig");
const A = std.mem.Allocator;
const manifest = @import("transaction_checkpoint.zig");
const loose = @import("transaction_loose.zig");

/// Count attempted loose-object opens, retained hits and complete object
/// byte reservations, including repeats. This excludes fixed metadata,
/// CPU, allocations, and I/O by external providers.
pub const WorkBudget = struct { visits: u64, bytes: u64 };
pub const WorkPhase = enum { full_replay, checkpoint_replay, pending_parts, reader_pins };
pub const WorkUsage = struct {
    full_replay: WorkBudget = .{ .visits = 0, .bytes = 0 },
    checkpoint_replay: WorkBudget = .{ .visits = 0, .bytes = 0 },
    pending_parts: WorkBudget = .{ .visits = 0, .bytes = 0 },
    reader_pins: WorkBudget = .{ .visits = 0, .bytes = 0 },
    exhausted_in: ?WorkPhase = null,
};

/// One meter for the entire exclusive open, installed before the first
/// arena access and detached before returning a live handle.
pub const OpenWork = struct {
    keeper: ?@import("transaction_keeper.zig").Binding = null,
    max_tail: u64 = 0,
    meter: loose.Meter,
    previous: WorkBudget,
    usage: *WorkUsage,

    pub fn init(limits: WorkBudget, usage: *WorkUsage) OpenWork {
        usage.* = .{};
        return .{ .meter = .{ .visits = limits.visits, .bytes = limits.bytes }, .previous = limits, .usage = usage };
    }

    pub fn account(self: *OpenWork, comptime phase: WorkPhase) void {
        @field(self.usage, @tagName(phase)) = .{
            .visits = self.previous.visits - self.meter.visits,
            .bytes = self.previous.bytes - self.meter.bytes,
        };
        self.previous = .{ .visits = self.meter.visits, .bytes = self.meter.bytes };
        if (self.meter.exhausted and self.usage.exhausted_in == null) self.usage.exhausted_in = phase;
    }
};

/// Only an independently verified prefix may supply the starting cut.
/// The default opener does a full replay. Audit mode additionally measures
/// suffix replay against it under the same exclusive directory lock.
pub const Audit = struct {
    bytes: []const u8,
    policy: t.Digest,
    max_tail: u64,
};

pub const Verdict = enum { full, invalid_image, wrong_domain, wrong_policy, too_old, different_cut, matched };
pub const Report = struct {
    verdict: Verdict = .full,
    selected: u64 = 0,
    base: ?u64 = null,
    tail_replayed: u64 = 0,
};

const Probe = struct {
    image: manifest.Image,
    verified: bool = false,
};

fn candidate(dir: *const directory.Directory, config: directory.Config, audit: Audit, report: *Report) ?Probe {
    const image = manifest.Image.decode(audit.bytes) catch {
        report.verdict = .invalid_image;
        return null;
    };
    report.base = image.head.generation;
    if (!std.meta.eql(dir.genesis, image.genesis) or !image.head.scope.eql(config.scope) or
        image.head.epoch != config.epoch or image.max_replies != config.max_replies or
        !std.meta.eql(image.authority, config.authority))
    {
        report.verdict = .wrong_domain;
        return null;
    }
    if (!std.meta.eql(image.policy, audit.policy)) {
        report.verdict = .wrong_policy;
        return null;
    }
    report.verdict = .different_cut;
    if (image.head.generation > dir.slot.generation) return null;
    if (dir.slot.generation - image.head.generation > audit.max_tail) {
        report.verdict = .too_old;
        return null;
    }
    return .{ .image = image };
}

/// An unusable hint cannot switch the selected slot. If full verification
/// fails, even a self-consistent checkpoint must never keep the store open.
pub fn compare(a: A, dir: *directory.Directory, config: directory.Config, audit: Audit, report: *Report) !Cut {
    return compareOpen(a, dir, config, audit, report, null);
}

pub fn compareOpen(a: A, dir: *directory.Directory, config: directory.Config, audit: Audit, report: *Report, work: ?*OpenWork) !Cut {
    report.* = .{ .selected = dir.slot.generation };
    var proof = candidate(dir, config, audit, report);
    const full = try replayOpen(a, dir, config, if (proof) |*p| p else null, null, work);
    errdefer a.free(full.rows);
    const p = proof orelse return full;
    if (!p.verified) return full;
    const tail = try replayOpen(a, dir, config, null, p.image, work);
    defer a.free(tail.rows);
    if (!std.meta.eql(full.head, tail.head) or full.intent_debt != tail.intent_debt or full.home_sealed != tail.home_sealed or full.public_window != tail.public_window or
        full.finish_debt != tail.finish_debt or full.rows.len != tail.rows.len) return error.Corrupt;
    for (full.rows, tail.rows) |left, right| {
        if (!std.meta.eql(left, right)) return error.Corrupt;
    }
    report.verdict = .matched;
    report.tail_replayed = dir.slot.generation - p.image.head.generation;
    return full;
}

pub const Cut = struct { head: r.Descriptor, rows: []t.grants.Row, intent_debt: u64, finish_debt: u64, home_sealed: bool, public_window: u64 };

pub fn recover(a: A, dir: *directory.Directory, config: directory.Config) !Cut {
    return recoverOpen(a, dir, config, null);
}

pub fn recoverOpen(a: A, dir: *directory.Directory, config: directory.Config, work: ?*OpenWork) !Cut {
    if (work) |tracker| if (tracker.keeper) |keeper| {
        const image = keeper.base();
        const profile = dir.data.options.transaction orelse return error.UnsupportedReopenBudget;
        if (!keeper.matches(profile) or !std.meta.eql(dir.genesis, image.genesis) or
            !image.head.scope.eql(config.scope) or image.head.epoch != config.epoch or
            image.max_replies != config.max_replies or !std.meta.eql(image.authority, config.authority) or
            image.head.generation > dir.slot.generation) return error.CheckpointMismatch;
        if (dir.slot.generation - image.head.generation > tracker.max_tail) return error.CheckpointTailExceeded;
        return replayOpen(a, dir, config, null, image, work);
    };
    return replayOpen(a, dir, config, null, null, work);
}

fn replayOpen(a: A, dir: *directory.Directory, config: directory.Config, probe: ?*Probe, base: ?manifest.Image, work: ?*OpenWork) !Cut {
    if (work) |tracker| {
        const profile = dir.data.options.transaction orelse return error.UnsupportedReopenBudget;
        if (profile.meter != &tracker.meter) return error.UnsupportedReopenBudget;
    }
    defer if (work) |tracker| {
        if (base == null) tracker.account(.full_replay) else tracker.account(.checkpoint_replay);
    };
    return replay(a, dir, config, probe, base) catch |err| return classify(err);
}

/// Never serve a partial replay. Resource exhaustion, a read failure or
/// denied access also prevents a verdict, but does not prove corrupt bytes.
fn classify(err: anyerror) anyerror {
    return switch (err) {
        error.OutOfMemory, error.Canceled, error.InputOutput, error.WouldBlock, error.AccessDenied, error.PermissionDenied, error.SystemResources, error.SystemFdQuotaExceeded, error.ProcessFdQuotaExceeded, error.LockViolation, error.NoDevice, error.DeviceBusy, error.FileBusy, error.NoSpaceLeft, error.Unexpected, error.ConfigurationMismatch => err,
        else => error.Corrupt,
    };
}

fn replay(a: A, dir: *directory.Directory, config: directory.Config, probe: ?*Probe, base: ?manifest.Image) !Cut {
    const chosen = dir.slot;
    const final = try state.descriptor(&dir.data, a, chosen.descriptor, config.scope, config.epoch, chosen.generation);
    if (!std.meta.eql(final.previous, chosen.previous)) return error.Corrupt;
    const index = state.State{
        .a = a,
        .data = &dir.data,
        .head = final,
        .hash = chosen.descriptor,
        .rows = &.{},
        .max_replies = config.max_replies,
        .verify_only = true,
        .import_history = config.import_history,
    };
    if (!std.meta.eql(try index.history(0), dir.genesis)) return error.Corrupt;
    const genesis = if (chosen.generation == 0) final else try state.descriptor(&dir.data, a, dir.genesis, config.scope, config.epoch, 0);
    const origin = try r.Origin.decode(genesis.digest);
    if ((origin.profile == .guarded) != (config.space != null)) return error.Corrupt;
    if (dir.cooperative) |expected| {
        if ((origin.profile == .cooperative) != expected) return error.Corrupt;
    }
    if (config.public_window) |expected| {
        if (origin.public_window != expected) return error.ConfigurationMismatch;
    }
    var current = index;
    if (base) |image| {
        current.hash = try index.history(image.head.generation);
        if (!std.meta.eql(current.hash, image.address())) return error.Corrupt;
        current.head = try state.descriptor(&dir.data, a, current.hash, config.scope, config.epoch, image.head.generation);
        if (!std.meta.eql(current.head, image.head)) return error.Corrupt;
        current.intent_debt = image.intent_debt;
        // The verified checkpoint is itself a decision, forbidden while sealed.
        if (current.head.op != .checkpoint) return error.Corrupt;
    } else {
        current.hash = dir.genesis;
        current.head = genesis;
    }
    var rows = try bal.load(a, config.scope, current.tree(.allocations));
    errdefer a.free(rows);
    var finish_debt = try bal.finishDebt(rows);
    if (finish_debt > config.max_replies) return error.Corrupt;
    if (base) |image| {
        if (finish_debt != image.finish_debt) return error.Corrupt;
    } else for (rows) |row| {
        if (row.generation != 1 or row.kind != .envelope or row.parent_reservation_id != null or
            row.status != .open or row.initial != row.free) return error.Corrupt;
    }
    while (current.head.generation < chosen.generation) {
        current.rows = rows;
        current.finish_debt = finish_debt;
        const n = current.head.generation + 1;
        const address = try index.history(n);
        const d = if (n == chosen.generation) final else try state.descriptor(&dir.data, a, address, config.scope, config.epoch, n);
        var next = try current.verifySuccessor(d, address);
        defer next.deinit(a);
        if (next.rows) |changed| {
            a.free(rows);
            rows = changed;
            next.rows = null;
        }
        current.head = next.head;
        current.hash = next.hash;
        current.intent_debt = next.intent_debt;
        current.home_sealed = next.home_sealed;
        finish_debt = next.finish_debt;
        if (probe) |p| {
            const image = p.image;
            if (image.head.generation == n) {
                p.verified = std.meta.eql(image.head, current.head) and std.meta.eql(image.address(), current.hash) and
                    image.finish_debt == finish_debt and image.intent_debt == current.intent_debt;
            }
        }
    }
    return .{ .head = current.head, .rows = rows, .intent_debt = current.intent_debt, .finish_debt = finish_debt, .home_sealed = current.home_sealed, .public_window = origin.public_window };
}
