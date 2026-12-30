//! Typed, bounded Compass priorities and signals. Values remain separate from authority.

const std = @import("std");

pub const max_priorities = 16;
pub const max_signals = 64;

pub const State = enum { active, paused, retired };
pub const Disclosure = enum { private, shared_fragment };
pub const SignalKind = enum { observation, inference };

pub const Value = union(enum) {
    quantitative: struct { amount: i64, unit: []const u8 },
    qualitative: []const u8,
    unmeasured,
};

pub const Priority = struct {
    name: []const u8,
    definition: []const u8,
    desired_outcome: []const u8,
    preferred_tradeoff: []const u8,
    hard_boundary: []const u8,
    value: Value,
    retired: bool = false,
};

pub const Signal = struct {
    source: []const u8,
    observed_at_ms: u64,
    unit: ?[]const u8,
    coverage: []const u8,
    confidence_per_mille: u16,
    kind: SignalKind,
    value: Value,
};

pub const Compass = struct {
    owner_id: []const u8,
    context: []const u8,
    revision: u64 = 1,
    disclosure: Disclosure = .private,
    state: State = .active,
    priorities: [max_priorities]Priority = undefined,
    priority_count: usize = 0,
    signals: [max_signals]Signal = undefined,
    signal_count: usize = 0,

    pub fn init(owner_id: []const u8, context: []const u8) !Compass {
        if (owner_id.len == 0 or context.len == 0) return error.InvalidCompass;
        return .{ .owner_id = owner_id, .context = context };
    }

    pub fn addPriority(self: *Compass, priority: Priority) !void {
        if (self.state == .retired) return error.CompassRetired;
        if (priority.name.len == 0 or priority.definition.len == 0 or priority.hard_boundary.len == 0) return error.InvalidPriority;
        if (self.priority_count == max_priorities) return error.PriorityLimit;
        for (self.priorities[0..self.priority_count]) |existing|
            if (std.mem.eql(u8, existing.name, priority.name)) return error.DuplicatePriority;
        const revision = try nextRevision(self.revision);
        self.priorities[self.priority_count] = priority;
        self.priority_count += 1;
        self.revision = revision;
    }

    pub fn addSignal(self: *Compass, signal: Signal) !void {
        if (self.state == .retired) return error.CompassRetired;
        if (signal.source.len == 0 or signal.coverage.len == 0 or signal.confidence_per_mille > 1000) return error.InvalidSignal;
        if (self.signal_count == max_signals) return error.SignalLimit;
        const revision = try nextRevision(self.revision);
        self.signals[self.signal_count] = signal;
        self.signal_count += 1;
        self.revision = revision;
    }

    pub fn setState(self: *Compass, next: State) !void {
        if (self.state == .retired and next != .retired) return error.RetirementIsFinal;
        if (self.state != next) {
            const revision = try nextRevision(self.revision);
            self.state = next;
            self.revision = revision;
        }
    }

    pub fn replacePriority(self: *Compass, index: usize, value: Priority) !void {
        if (self.state == .retired) return error.CompassRetired;
        if (index >= self.priority_count) return error.UnknownPriority;
        const prior = self.priorities[index];
        if (prior.retired) return error.PriorityRetired;
        if (value.retired or !std.mem.eql(u8, prior.name, value.name) or value.definition.len == 0 or value.hard_boundary.len == 0) return error.InvalidPriority;
        if (samePriority(prior, value)) return;
        const revision = try nextRevision(self.revision);
        self.priorities[index] = value;
        self.revision = revision;
    }

    pub fn retirePriority(self: *Compass, index: usize) !void {
        if (self.state == .retired) return error.CompassRetired;
        if (index >= self.priority_count) return error.UnknownPriority;
        if (self.priorities[index].retired) return;
        const revision = try nextRevision(self.revision);
        self.priorities[index].retired = true;
        self.revision = revision;
    }

    pub fn canUse(self: *const Compass, accepted_revision: u64) bool {
        return self.state == .active and self.revision == accepted_revision;
    }

    /// A shared presentation omits every private Compass fragment.
    pub fn canDiscloseToShared(self: *const Compass) bool {
        return self.disclosure == .shared_fragment;
    }
};

pub fn nextRevision(revision: u64) !u64 {
    return std.math.add(u64, revision, 1) catch error.RevisionOverflow;
}

fn samePriority(a: Priority, b: Priority) bool {
    inline for (.{ "name", "definition", "desired_outcome", "preferred_tradeoff", "hard_boundary" }) |field| {
        if (!std.mem.eql(u8, @field(a, field), @field(b, field))) return false;
    }
    if (std.meta.activeTag(a.value) != std.meta.activeTag(b.value)) return false;
    return switch (a.value) {
        .unmeasured => true,
        .qualitative => |text| std.mem.eql(u8, text, b.value.qualitative),
        .quantitative => |q| q.amount == b.value.quantitative.amount and std.mem.eql(u8, q.unit, b.value.quantitative.unit),
    };
}

test "init rejects empty owner id or context" {
    try std.testing.expectError(error.InvalidCompass, Compass.init("", "ctx"));
    try std.testing.expectError(error.InvalidCompass, Compass.init("owner", ""));
    try std.testing.expectError(error.InvalidCompass, Compass.init("", ""));
}
