//! Owner-authorized bounded maintenance planning, LOCAL DRY-RUN only.
//! Plans are observations, never capabilities for repair writes or remote effects.
const std = @import("std");
const authority = @import("authority.zig");
pub const Strategy = enum { inspect_local, verify_local };
pub const Limits = struct { max_nodes: u8 = 3, max_steps: u16 = 32, max_bytes: u64 = 65536, duration_ms: u64 = 60000 };
pub const Observation = struct {
    shutdown: bool = false,
    export_requested: bool = false,
    unknown: bool = false,
    fenced: bool = false,
    nodes: u8 = 1,
    steps: u16 = 1,
    input_bytes: u64,
    needs_verification: bool = false,
    allow_inspect: bool = true,
    allow_verify: bool = false,
};
pub const Plan = struct {
    binding: authority.Binding,
    lease: authority.Lease,
    session: [16]u8,
    control_head: u64,
    strategy: Strategy,
    nodes: u8,
    steps: u16,
    input_bytes: u64,
};
fn safety(observation: Observation) !void {
    // Owner shutdown/export takes precedence even over otherwise valid work.
    if (observation.shutdown) return error.OwnerShutdown;
    if (observation.export_requested) return error.OwnerExport;
    if (observation.unknown or observation.fenced) return error.UnknownObservation;
}
pub fn prepare(grant: authority.Grant, binding: authority.Binding, current: authority.Current, observation: Observation, limits: Limits) !Plan {
    try safety(observation);
    if (limits.max_nodes == 0 or limits.max_nodes > 3 or limits.max_steps == 0 or limits.max_steps > 32 or
        limits.max_bytes == 0 or limits.max_bytes > 65536 or limits.duration_ms == 0 or limits.duration_ms > 60000) return error.InvalidLimits;
    if (observation.nodes == 0 or observation.nodes > limits.max_nodes or observation.steps == 0 or observation.steps > limits.max_steps or
        observation.input_bytes == 0 or observation.input_bytes > limits.max_bytes or observation.input_bytes > binding.resources.input_bytes) return error.ResourceLimit;
    try authority.checkCurrent(.admission, grant, binding, current, null);
    const deadline = @min(std.math.add(u64, current.now_ms, limits.duration_ms) catch return error.Overflow, grant.expires_ms);
    const lease: authority.Lease = .{ .started_ms = current.now_ms, .deadline_ms = deadline };
    try authority.checkCurrent(.lease, grant, binding, current, lease);
    const strategy: Strategy = if (observation.needs_verification and observation.allow_verify) .verify_local else if (observation.allow_inspect) .inspect_local else return error.NoAuthorizedStrategy;
    return .{ .binding = binding, .lease = lease, .session = current.session, .control_head = current.current_control_head, .strategy = strategy, .nodes = observation.nodes, .steps = observation.steps, .input_bytes = observation.input_bytes };
}
/// Re-check trusted current authority; no plan replay bypass, no actual effects.
/// Completion principal is the existing fixture executor required by work authority.
pub fn verify(plan: Plan, grant: authority.Grant, current: authority.Current, observation: Observation) !void {
    try safety(observation);
    if (observation.nodes != plan.nodes or observation.steps != plan.steps or observation.input_bytes != plan.input_bytes) return error.ChangedObservation;
    if ((plan.strategy == .inspect_local and !observation.allow_inspect) or (plan.strategy == .verify_local and !observation.allow_verify)) return error.NoAuthorizedStrategy;
    var bound_current = current;
    bound_current.creating_session = plan.session;
    bound_current.expected_control_head = plan.control_head;
    try authority.checkCurrent(.completion, grant, plan.binding, bound_current, plan.lease);
}

pub const DryStage = enum { inspect, propose, authorized_plan, verified, refused, unknown };
pub const DryTerminal = enum { verified, refused, unknown };
pub const DryRecord = struct {
    version: u8 = 1,
    stages: [4]DryStage,
    stage_count: u8,
    terminal: DryTerminal,
    reason: ?[]const u8 = null, //static error-name bytes, no allocation/secret material
    plan: ?Plan = null,
};
/// Single-use volatile local adapter. Unknown is sticky until owner closes it;
/// there is no reset/restart/retry-as-new API and no effect execution method.
pub const DryRun = struct {
    mode: enum { ready, finished, fenced_unknown, closed } = .ready,
    pub fn close(self: *DryRun) void {
        self.mode = .closed;
    }
    pub fn run(self: *DryRun, grant: authority.Grant, binding: authority.Binding, owner: authority.Current, executor: authority.Current, before: Observation, after: Observation, limits: Limits) !DryRecord {
        switch (self.mode) {
            .closed => return error.OwnerShutdown,
            .finished => return error.AlreadyFinished,
            .fenced_unknown => return error.UnknownResult,
            .ready => {},
        }
        const p = prepare(grant, binding, owner, before, limits) catch |err| {
            const unknown = err == error.UnknownObservation;
            self.mode = if (unknown) .fenced_unknown else .finished;
            return .{ .stages = .{ .inspect, if (unknown) .unknown else .refused, .refused, .refused }, .stage_count = 2, .terminal = if (unknown) .unknown else .refused, .reason = @errorName(err) };
        };
        verify(p, grant, executor, after) catch |err| {
            const unknown = err == error.UnknownObservation;
            self.mode = if (unknown) .fenced_unknown else .finished;
            return .{ .stages = .{ .inspect, .propose, .authorized_plan, if (unknown) .unknown else .refused }, .stage_count = 4, .terminal = if (unknown) .unknown else .refused, .reason = @errorName(err), .plan = p };
        };
        self.mode = .finished;
        return .{ .stages = .{ .inspect, .propose, .authorized_plan, .verified }, .stage_count = 4, .terminal = .verified, .plan = p };
    }
};

test "verify strategy authorization boundary" {
    var plan = Plan{
        .binding = undefined,
        .lease = .{ .started_ms = 0, .deadline_ms = 100 },
        .session = [_]u8{0} ** 16,
        .control_head = 0,
        .strategy = .inspect_local,
        .nodes = 1,
        .steps = 1,
        .input_bytes = 10,
    };
    var obs = Observation{
        .input_bytes = 10,
        .allow_inspect = false,
        .allow_verify = false,
    };
    try std.testing.expectEqual(error.NoAuthorizedStrategy, verify(plan, undefined, undefined, obs));

    plan.strategy = .verify_local;
    obs.allow_verify = false;
    try std.testing.expectEqual(error.NoAuthorizedStrategy, verify(plan, undefined, undefined, obs));
}
