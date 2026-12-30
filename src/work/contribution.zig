//! Isolated synthetic work accounting. Fixed fields own all retained data.
//! The existing ledger/intent borrow strings only within reconstruction calls.
const std = @import("std");
const types = @import("types.zig");
const ledger = @import("../economy/ledger.zig");
const intent = @import("../economy/intent.zig");
pub const asset = ledger.asset;
pub const scale = types.credit_scale;
pub const pool_account = "work-test-pool";
pub const provider_account = "fixture-b";
pub const Status = enum { queued, leased, unknown, accepted, cancelled };
pub const Admission = struct {
    job_id: types.Id,
    chunk_id: types.Id,
    entitlement_id: types.Id,
    grant_id: types.Id,
    grant_revision: u64,
    source_digest: types.Digest,
    input_digest: types.Digest,
    quote_units: i64,
    policy: types.Policy = .work_test_v1,
    operator: types.Operator = .sum_i64_v1,
};
/// Service-owned current authority, never copied from candidate result fields.
pub const Context = struct {
    branch_id: u64 = 2,
    session_id: types.Id,
    now_ms: u64,
    grant_id: types.Id,
    grant_revision: u64,
    grant_expires_ms: u64,
    grant_current: bool,
};
pub const Attempt = struct {
    id: types.Id,
    generation: u64,
    issued_ms: u64,
    deadline_ms: u64,
    session_id: types.Id,
};
/// Candidate fields are compared to independently retained admission and attempt.
pub const Claim = struct {
    job_id: types.Id,
    chunk_id: types.Id,
    entitlement_id: types.Id,
    attempt_id: types.Id,
    generation: u64,
    provider: []const u8,
    source_digest: types.Digest,
    input_digest: types.Digest,
    quote_units: i64,
    result: i64,
    policy: types.Policy = .work_test_v1,
    operator: types.Operator = .sum_i64_v1,
};
pub const Accepted = struct { operation_id: types.Id, result: i64, accepted_ms: u64, admission: Admission, attempt: Attempt };
pub const Entry = struct {
    admission: Admission,
    values: [types.max_chunk_values]i64 = .{0} ** types.max_chunk_values,
    value_count: usize,
    admitted_ms: u64,
    status: Status = .queued,
    attempt: ?Attempt = null,
    accepted: ?Accepted = null,
    cancel_operation: ?types.Id = null,
};
pub const Totals = struct { pool: i64 = types.initial_pool_units, provider: i64 = 0, held: i64 = 0, postings: usize = 0 };
pub const Store = struct {
    creating_session: types.Id,
    clock_high_water: u64 = 0,
    entries: [types.max_chunks]Entry = undefined,
    count: usize = 0,
    totals: Totals = .{},

    pub fn init(session_id: types.Id) !Store {
        if (!types.validId(session_id)) return error.InvalidIdentity;
        return .{ .creating_session = session_id };
    }
    pub fn find(self: *const Store, entitlement: types.Id) ?*const Entry {
        for (self.entries[0..self.count]) |*entry| if (same(entry.admission.entitlement_id, entitlement)) return entry;
        return null;
    }
    fn index(self: *const Store, entitlement: types.Id) !usize {
        for (self.entries[0..self.count], 0..) |entry, i| if (same(entry.admission.entitlement_id, entitlement)) return i;
        return error.UnknownEntitlement;
    }
    fn context(self: *const Store, ctx: Context, admission: ?Admission, need_grant: bool) !void {
        if (ctx.branch_id != 2) return error.ControlBranchRequired;
        if (!same(ctx.session_id, self.creating_session)) return error.WorkQuarantined;
        if (ctx.now_ms < self.clock_high_water) return error.ClockRollback;
        if (need_grant) {
            if (!ctx.grant_current or ctx.now_ms >= ctx.grant_expires_ms) return error.GrantUnavailable;
            if (admission) |a| if (!same(ctx.grant_id, a.grant_id) or ctx.grant_revision != a.grant_revision) return error.GrantUnavailable;
        }
    }
    /// Copies authoritative values. Service composes all job chunks on private state.
    pub fn admit(self: *Store, ctx: Context, admission: Admission, values: []const i64) !void {
        try self.context(ctx, admission, true);
        try validAdmission(admission, values);
        if (self.find(admission.entitlement_id)) |prior| {
            if (!equalAdmission(prior.admission, admission) or !std.mem.eql(i64, prior.values[0..prior.value_count], values)) return error.ClaimConflict;
            return;
        }
        if (self.count == self.entries.len) return error.ContributionLimit;
        var job_chunks: usize = 0;
        for (self.entries[0..self.count]) |prior| {
            if (same(prior.admission.chunk_id, admission.chunk_id)) return error.ClaimConflict;
            if (same(prior.admission.job_id, admission.job_id)) job_chunks += 1;
        }
        if (job_chunks == types.max_chunks_per_job) return error.ContributionLimit;
        var next = self.*;
        var entry: Entry = .{ .admission = admission, .value_count = values.len, .admitted_ms = ctx.now_ms };
        @memcpy(entry.values[0..values.len], values);
        next.entries[next.count] = entry;
        next.count += 1;
        try self.commit(&next, ctx.now_ms);
    }
    /// No uncertain retry API: the first bounded attempt owns the entitlement.
    pub fn lease(self: *Store, ctx: Context, entitlement: types.Id, attempt: Attempt) !void {
        const i = try self.index(entitlement);
        const entry = &self.entries[i];
        try self.context(ctx, entry.admission, true);
        if (!types.validId(attempt.id) or attempt.generation != 1 or !same(attempt.session_id, ctx.session_id)) return error.InvalidAttempt;
        if (attempt.issued_ms != ctx.now_ms or attempt.deadline_ms <= ctx.now_ms or attempt.deadline_ms > ctx.grant_expires_ms or attempt.deadline_ms - ctx.now_ms > types.max_lease_ms) return error.InvalidDeadline;
        if (entry.attempt) |prior| {
            if (equalAttempt(prior, attempt)) return;
            return error.UncertainRetryForbidden;
        }
        if (entry.status != .queued) return error.IntentUnavailable;
        for (self.entries[0..self.count]) |prior| if (prior.attempt) |a| if (same(a.id, attempt.id)) return error.ClaimConflict;
        var next = self.*;
        next.entries[i].attempt = attempt;
        next.entries[i].status = .leased;
        try self.commit(&next, ctx.now_ms);
    }
    /// Unknown is safe even after revocation/expiry; it retains the entire hold.
    pub fn markUnknown(self: *Store, ctx: Context, entitlement: types.Id) !void {
        const i = try self.index(entitlement);
        try self.context(ctx, null, false);
        if (self.entries[i].status == .unknown) return;
        if (self.entries[i].status != .leased) return error.IntentUnavailable;
        var next = self.*;
        next.entries[i].status = .unknown;
        try self.commit(&next, ctx.now_ms);
    }
    /// Recomputes authoritative values, then captures the immutable full quote.
    /// New request IDs cannot create another accepted entitlement or posting.
    pub fn complete(self: *Store, ctx: Context, operation_id: types.Id, claim: Claim) !Accepted {
        const i = try self.index(claim.entitlement_id);
        const entry = &self.entries[i];
        try self.context(ctx, entry.admission, true);
        if (!types.validId(operation_id)) return error.InvalidIdentity;
        try validClaim(entry.*, claim);
        if (entry.accepted) |accepted| return accepted;
        const attempt = entry.attempt orelse return error.InvalidAttempt;
        if (ctx.now_ms >= attempt.deadline_ms) return error.AttemptExpired;
        if (entry.status != .leased and entry.status != .unknown) return error.IntentUnavailable;
        var next = self.*;
        next.entries[i].accepted = .{ .operation_id = operation_id, .result = claim.result, .accepted_ms = ctx.now_ms, .admission = entry.admission, .attempt = attempt };
        next.entries[i].status = .accepted;
        try self.commit(&next, ctx.now_ms);
        return next.entries[i].accepted.?;
    }
    /// Only a queued, never-leased chunk can release its reservation.
    pub fn cancel(self: *Store, ctx: Context, operation_id: types.Id, entitlement: types.Id) !void {
        const i = try self.index(entitlement);
        try self.context(ctx, self.entries[i].admission, true);
        if (!types.validId(operation_id)) return error.InvalidIdentity;
        if (self.entries[i].status == .cancelled) return;
        if (self.entries[i].status != .queued or self.entries[i].attempt != null) return error.UnknownHoldRequired;
        var next = self.*;
        next.entries[i].status = .cancelled;
        next.entries[i].cancel_operation = operation_id;
        try self.commit(&next, ctx.now_ms);
    }
    fn commit(self: *Store, next: *Store, now: u64) !void {
        next.clock_high_water = now;
        next.totals = try reconstruct(next);
        try next.validate();
        self.* = next.*;
    }
    /// Decoder boundary: reconstruct all admitted holds and exact terminal effects.
    pub fn validate(self: *const Store) !void {
        const actual = try reconstruct(self);
        if (!std.meta.eql(actual, self.totals)) return error.InvalidContributionRecord;
    }
};
fn same(a: anytype, b: @TypeOf(a)) bool {
    return std.mem.eql(u8, &a, &b);
}
fn equalAdmission(a: Admission, b: Admission) bool {
    return std.meta.eql(a, b);
}
fn equalAttempt(a: Attempt, b: Attempt) bool {
    return std.meta.eql(a, b);
}
fn validAdmission(a: Admission, values: []const i64) !void {
    if (!types.validId(a.job_id) or !types.validId(a.chunk_id) or !types.validId(a.entitlement_id) or !types.validId(a.grant_id) or a.grant_revision == 0) return error.InvalidIdentity;
    if (values.len == 0 or values.len > types.max_chunk_values) return error.InputLimit;
    if (a.quote_units < types.min_quote_units or a.quote_units > types.max_quote_units) return error.InvalidQuote;
    if (!same(try types.vectorDigest(values), a.input_digest)) return error.InputMismatch;
    _ = try types.checkedSum(values);
}
fn validClaim(entry: Entry, claim: Claim) !void {
    const a = entry.admission;
    const attempt = entry.attempt orelse return error.InvalidAttempt;
    if (!same(a.job_id, claim.job_id) or !same(a.chunk_id, claim.chunk_id) or !same(a.entitlement_id, claim.entitlement_id) or !same(a.source_digest, claim.source_digest) or !same(a.input_digest, claim.input_digest) or a.quote_units != claim.quote_units or a.policy != claim.policy or a.operator != claim.operator or !same(attempt.id, claim.attempt_id) or attempt.generation != claim.generation or !std.mem.eql(u8, claim.provider, provider_account)) return error.ClaimConflict;
    if (try types.checkedSum(entry.values[0..entry.value_count]) != claim.result) return error.ResultMismatch;
}
fn reconstruct(self: *const Store) !Totals {
    if (!types.validId(self.creating_session) or self.count > types.max_chunks) return error.InvalidContributionRecord;
    var jobs: usize = 0;
    for (self.entries[0..self.count], 0..) |entry, i| {
        var seen = false;
        for (self.entries[0..i]) |prior| if (same(prior.admission.job_id, entry.admission.job_id)) {
            seen = true;
        };
        if (!seen) jobs += 1;
    }
    if (jobs > types.max_jobs) return error.ContributionLimit;
    var book: ledger.Ledger = .{};
    var intents: intent.Store = .{};
    try book.addAccount(pool_account, types.initial_pool_units);
    try book.addAccount(provider_account, 0);
    // These strings never escape this call; Store is freely movable/copyable.
    var ids: [types.max_chunks][32]u8 = undefined;
    var operations: [types.max_chunks][32]u8 = undefined;
    for (self.entries[0..self.count], 0..) |entry, i| {
        if (entry.admitted_ms > self.clock_high_water or entry.value_count == 0 or entry.value_count > types.max_chunk_values) return error.InvalidContributionRecord;
        try validAdmission(entry.admission, entry.values[0..entry.value_count]);
        var job_chunks: usize = 1;
        for (self.entries[0..i]) |prior| {
            if (same(prior.admission.entitlement_id, entry.admission.entitlement_id) or same(prior.admission.chunk_id, entry.admission.chunk_id)) return error.InvalidContributionRecord;
            if (same(prior.admission.job_id, entry.admission.job_id)) job_chunks += 1;
            if (entry.attempt) |a| if (prior.attempt) |b| if (same(a.id, b.id)) return error.InvalidContributionRecord;
            const op: ?types.Id = if (entry.accepted) |a| a.operation_id else entry.cancel_operation;
            const old: ?types.Id = if (prior.accepted) |a| a.operation_id else prior.cancel_operation;
            if (op != null and old != null and same(op.?, old.?)) return error.InvalidContributionRecord;
        }
        if (job_chunks > types.max_chunks_per_job) return error.InvalidContributionRecord;
        ids[i] = std.fmt.bytesToHex(entry.admission.entitlement_id, .lower);
        _ = try intents.reserve(&book, 2, &ids[i], pool_account, provider_account, entry.admission.quote_units);
        if (entry.attempt) |a| {
            if (!types.validId(a.id) or a.generation != 1 or !same(a.session_id, self.creating_session) or a.issued_ms < entry.admitted_ms or a.issued_ms > self.clock_high_water or a.deadline_ms <= a.issued_ms or a.deadline_ms - a.issued_ms > types.max_lease_ms) return error.InvalidContributionRecord;
        }
        switch (entry.status) {
            .queued => if (entry.attempt != null or entry.accepted != null or entry.cancel_operation != null) return error.InvalidContributionRecord,
            .leased, .unknown => {
                if (entry.attempt == null or entry.accepted != null or entry.cancel_operation != null) return error.InvalidContributionRecord;
                if (entry.status == .unknown) try intents.markUnknown(&ids[i]);
            },
            .accepted => {
                const accepted = entry.accepted orelse return error.InvalidContributionRecord;
                if (entry.attempt == null or entry.cancel_operation != null or !types.validId(accepted.operation_id) or !equalAdmission(accepted.admission, entry.admission) or !equalAttempt(accepted.attempt, entry.attempt.?) or accepted.accepted_ms < entry.attempt.?.issued_ms or accepted.accepted_ms >= entry.attempt.?.deadline_ms or accepted.accepted_ms > self.clock_high_water or accepted.result != try types.checkedSum(entry.values[0..entry.value_count])) return error.InvalidContributionRecord;
                operations[i] = std.fmt.bytesToHex(accepted.operation_id, .lower);
                _ = try intents.capture(&book, 2, &operations[i], &ids[i], entry.admission.quote_units);
            },
            .cancelled => {
                const operation = entry.cancel_operation orelse return error.InvalidContributionRecord;
                if (entry.attempt != null or entry.accepted != null or !types.validId(operation)) return error.InvalidContributionRecord;
                operations[i] = std.fmt.bytesToHex(operation, .lower);
                _ = try intents.release(&book, 2, &operations[i], &ids[i], entry.admission.quote_units);
            },
        }
    }
    if (try book.totalBalance() != types.initial_pool_units) return error.InvalidContributionRecord;
    const pool = book.find(pool_account).?;
    return .{ .pool = pool.balance, .provider = book.find(provider_account).?.balance, .held = pool.held, .postings = book.posting_count };
}
