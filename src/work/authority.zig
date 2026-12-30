//! Pure local fixture authority. Fixed values own their bytes; no ambient effects.
const std = @import("std");
const types = @import("types.zig");

pub const Principal = enum { fixture_a, fixture_b, other };
pub const Right = enum { compute_local, gift_access, sale_use };
pub const Privacy = enum { local_owner, remote_plaintext, confidential_remote };
pub const Role = enum { executor, relay };
pub const Status = enum { active, revoked };
pub const Stage = enum { admission, lease, completion, release };
pub const max_purpose_bytes = 80;

pub const Error = error{
    InvalidGrant,
    InvalidPurpose,
    UnsupportedRight,
    UnsupportedPrivacy,
    UnsupportedRole,
    UnsupportedReuse,
    ResourceLimit,
    Forbidden,
    BindingMismatch,
    RevisionConflict,
    Revoked,
    NotYetValid,
    Expired,
    ClockRollback,
    Quarantined,
    StaleAuthority,
    InvalidDeadline,
    LeaseExpired,
    Overflow,
};

pub const Purpose = struct {
    bytes: [max_purpose_bytes]u8 = .{0} ** max_purpose_bytes,
    len: u8 = 0,
    pub fn init(text: []const u8) Error!Purpose {
        if (text.len == 0 or text.len > max_purpose_bytes or !std.unicode.utf8ValidateSlice(text)) return error.InvalidPurpose;
        for (text) |byte| if (byte < 32 or byte == 127) return error.InvalidPurpose;
        var result: Purpose = .{};
        @memcpy(result.bytes[0..text.len], text);
        result.len = @intCast(text.len);
        return result;
    }
    pub fn validate(self: Purpose) Error!void {
        if (self.len == 0 or self.len > max_purpose_bytes) return error.InvalidPurpose;
        _ = try Purpose.init(self.bytes[0..self.len]);
    }
    pub fn eql(self: Purpose, other: Purpose) bool {
        if (self.len == 0 or self.len > max_purpose_bytes or other.len != self.len) return false;
        return std.mem.eql(u8, self.bytes[0..self.len], other.bytes[0..other.len]);
    }
};

pub const Scope = struct {
    store_id: types.Id,
    data_branch: u64 = 1,
    source_revision: u64,
    source_digest: types.Digest,
    purpose: Purpose,
    endpoint_id: types.Id,
    policy: types.Policy = .work_test_v1,
    operator: types.Operator = .sum_i64_v1,
};

/// Payload bytes count i64 values/results, excluding transport/record encoding.
pub const Resources = struct {
    values: u64,
    chunks: u64,
    attempts: u64,
    input_bytes: u64,
    output_bytes: u64,
    quote_units: i64,
    pub fn validate(self: Resources) Error!void {
        if (self.values == 0 or self.values > types.max_values or self.chunks == 0 or self.chunks > types.max_chunks_per_job or
            self.attempts == 0 or self.attempts > self.chunks * types.max_attempts_per_chunk or
            self.input_bytes == 0 or self.input_bytes > types.max_values * 8 or
            self.output_bytes == 0 or self.output_bytes > types.max_chunks_per_job * 8 or
            self.quote_units < types.min_quote_units or self.quote_units > types.max_quote_units) return error.ResourceLimit;
    }
    pub fn covers(self: Resources, requested: Resources) bool {
        return requested.values <= self.values and requested.chunks <= self.chunks and requested.attempts <= self.attempts and
            requested.input_bytes <= self.input_bytes and requested.output_bytes <= self.output_bytes and requested.quote_units <= self.quote_units;
    }
};

pub const Grant = struct {
    id: types.Id,
    revision: u64 = 1,
    generation: u64 = 1,
    issuer: Principal = .fixture_a,
    recipient: Principal = .fixture_b,
    scope: Scope,
    resources: Resources,
    right: Right = .compute_local,
    privacy: Privacy = .local_owner,
    role: Role = .executor,
    training: bool = false,
    onward_sharing: bool = false,
    persistent_retention: bool = false,
    not_before_ms: u64,
    expires_ms: u64,
    status: Status = .active,
};

pub fn validateGrant(grant: Grant) Error!void {
    if (!types.validId(grant.id) or !types.validId(grant.scope.store_id) or !types.validId(grant.scope.endpoint_id) or
        grant.revision == 0 or grant.generation == 0 or grant.scope.source_revision == 0 or grant.scope.data_branch != 1 or
        grant.issuer != .fixture_a or grant.recipient != .fixture_b or grant.expires_ms <= grant.not_before_ms or
        grant.expires_ms - grant.not_before_ms > types.max_grant_ms) return error.InvalidGrant;
    if (grant.right != .compute_local) return error.UnsupportedRight;
    if (grant.privacy != .local_owner) return error.UnsupportedPrivacy;
    if (grant.role != .executor) return error.UnsupportedRole;
    if (grant.training or grant.onward_sharing or grant.persistent_retention) return error.UnsupportedReuse;
    try grant.scope.purpose.validate();
    try grant.resources.validate();
}

/// Returns a copy; never mutates input or widens any grant field.
pub fn revoke(grant: Grant, expected_revision: u64) Error!Grant {
    try validateGrant(grant);
    if (expected_revision != grant.revision) return error.RevisionConflict;
    if (grant.status == .revoked) return grant;
    var result = grant;
    result.revision = std.math.add(u64, grant.revision, 1) catch return error.Overflow;
    result.generation = std.math.add(u64, grant.generation, 1) catch return error.Overflow;
    result.status = .revoked;
    return result;
}

pub const Binding = struct {
    grant_id: types.Id,
    grant_revision: u64,
    grant_generation: u64,
    controller: Principal = .fixture_a,
    recipient: Principal = .fixture_b,
    scope: Scope,
    resources: Resources,
};

/// Trusted caller facts. Application owns authentication, clock floors and heads.
pub const Current = struct {
    principal: Principal,
    session: types.Id,
    creating_session: types.Id,
    expected_control_head: u64,
    current_control_head: u64,
    now_ms: u64,
    record_clock_floor: u64,
    runtime_clock_floor: u64,
};
pub const Lease = struct { started_ms: u64, deadline_ms: u64 };

fn sameId(a: types.Id, b: types.Id) bool {
    return std.mem.eql(u8, &a, &b);
}
fn sameScope(a: Scope, b: Scope) bool {
    return sameId(a.store_id, b.store_id) and a.data_branch == b.data_branch and a.source_revision == b.source_revision and
        std.mem.eql(u8, &a.source_digest, &b.source_digest) and a.purpose.eql(b.purpose) and sameId(a.endpoint_id, b.endpoint_id) and
        a.policy == b.policy and a.operator == b.operator;
}

/// No grant minted by this check. Replay uses its original stage, never a bypass.
/// Lease/completion require the exact retained lease. No result pointers returned.
pub fn checkCurrent(stage: Stage, grant: Grant, binding: Binding, current: Current, lease: ?Lease) Error!void {
    try validateGrant(grant);
    try binding.scope.purpose.validate();
    try binding.resources.validate();
    if (binding.resources.chunks != (binding.resources.values + types.max_chunk_values - 1) / types.max_chunk_values or
        binding.resources.input_bytes != binding.resources.values * 8 or binding.resources.output_bytes != binding.resources.chunks * 8 or
        binding.resources.attempts < binding.resources.chunks) return error.ResourceLimit;
    if (current.now_ms < @max(current.record_clock_floor, current.runtime_clock_floor)) return error.ClockRollback;
    if (!types.validId(current.session) or !sameId(current.session, current.creating_session)) return error.Quarantined;
    if (current.expected_control_head != current.current_control_head) return error.StaleAuthority;
    if (stage == .completion) {
        if (current.principal != .fixture_b) return error.Forbidden;
    } else if (stage == .release) {
        if (current.principal != .fixture_a and current.principal != .fixture_b) return error.Forbidden;
    } else if (current.principal != .fixture_a) return error.Forbidden;
    if (binding.controller != grant.issuer or binding.recipient != grant.recipient) return error.Forbidden;
    if (!sameId(binding.grant_id, grant.id) or binding.grant_revision != grant.revision or binding.grant_generation != grant.generation) return error.RevisionConflict;
    if (!sameScope(binding.scope, grant.scope)) return error.BindingMismatch;
    if (!grant.resources.covers(binding.resources)) return error.ResourceLimit;
    if (grant.status != .active) return error.Revoked;
    if (current.now_ms < grant.not_before_ms) return error.NotYetValid;
    if (current.now_ms >= grant.expires_ms) return error.Expired;
    if (stage == .lease or stage == .completion) {
        const selected = lease orelse return error.InvalidDeadline;
        if ((stage == .lease and selected.started_ms != current.now_ms) or selected.started_ms < grant.not_before_ms or selected.started_ms > current.now_ms or
            selected.deadline_ms <= selected.started_ms or selected.deadline_ms > grant.expires_ms or
            selected.deadline_ms - selected.started_ms > types.max_lease_ms) return error.InvalidDeadline;
        if (current.now_ms >= selected.deadline_ms) return error.LeaseExpired;
    } else if (lease != null) return error.InvalidDeadline;
}
