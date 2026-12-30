//! Bounded owned workflow decisions. No authority grant, I/O or settlement.
const std = @import("std");
pub const types = @import("types.zig");
const Id = types.Id;
const Digest = types.Digest;
pub const Error = error{ InvalidId, InvalidInput, InvalidBinding, DuplicateId, JobLimit, UnknownJob, UnknownChunk, UnknownAttempt, InvalidState, Quarantined, ClockRegression, InvalidDeadline, ExpiredAttempt, WrongResult, Conflict, Overflow, InputLimit, RevisionOverflow, GenerationOverflow, NoChanges };
pub const ChunkStatus = enum { queued, leased, accepted, cancelled, unknown };
pub const AttemptStatus = enum { leased, accepted, unknown };
pub const OutboxStatus = enum { pending, accepted, unknown };
pub const JobStatus = enum { active, completed, cancelled, unknown };
pub const Completion = enum { accepted, replayed };
pub const provider = "fixture-b";
pub const Outbox = struct { attempt_id: Id, chunk_id: Id, entitlement_id: Id, input_digest: Digest, generation: u64, status: OutboxStatus = .pending };
pub const Attempt = struct {
    id: Id,
    chunk_id: Id,
    entitlement_id: Id,
    input_digest: Digest,
    policy: types.Policy = .work_test_v1,
    operator: types.Operator = .sum_i64_v1,
    provider_id: [9]u8 = "fixture-b".*,
    generation: u64,
    started_ms: u64,
    deadline_ms: u64,
    session: Id,
    status: AttemptStatus = .leased,
    result: ?i64 = null,
    outbox: Outbox,
};
pub const Chunk = struct {
    id: Id,
    entitlement_id: Id,
    offset: usize,
    count: usize,
    input_digest: Digest,
    quote_units: i64,
    generation: u64 = 0,
    status: ChunkStatus = .queued,
    attempts: [types.max_attempts_per_chunk]Attempt = undefined,
    attempt_count: usize = 0,
};
pub const Job = struct {
    id: Id,
    grant_id: Id,
    grant_revision: u64,
    source_store: Id,
    source_revision: u64,
    input_digest: Digest,
    policy: types.Policy = .work_test_v1,
    operator: types.Operator = .sum_i64_v1,
    session: Id,
    admitted_ms: u64,
    revision: u64 = 1,
    values: [types.max_values]i64 = undefined,
    value_count: usize,
    chunks: [types.max_chunks_per_job]Chunk = undefined,
    chunk_count: usize,
    pub fn summary(self: *const Job) JobStatus {
        var live = false;
        var unknown = false;
        var cancelled = false;
        for (self.chunks[0..self.chunk_count]) |chunk| switch (chunk.status) {
            .queued, .leased => live = true,
            .unknown => unknown = true,
            .cancelled => cancelled = true,
            .accepted => {},
        };
        return if (unknown) .unknown else if (live) .active else if (cancelled) .cancelled else .completed;
    }
    pub fn acceptedCount(self: *const Job) usize {
        var count: usize = 0;
        for (self.chunks[0..self.chunk_count]) |chunk| if (chunk.status == .accepted) {
            count += 1;
        };
        return count;
    }
};
/// All slices borrowed only for this call; successful admission copies values/IDs.
pub const Admission = struct {
    job_id: Id,
    grant_id: Id,
    grant_revision: u64,
    source_store: Id,
    source_revision: u64,
    input_digest: Digest,
    session: Id,
    now_ms: u64,
    values: []const i64,
    chunk_ids: []const Id,
    entitlement_ids: []const Id,
    quote_units: i64,
};
pub const Lease = struct { job_id: Id, chunk_id: Id, attempt_id: Id, session: Id, now_ms: u64, deadline_ms: u64, grant_expires_ms: u64 };
pub const Transition = struct { job_id: Id, chunk_id: Id, attempt_id: Id, generation: u64, session: Id, now_ms: u64 };
pub const Claim = struct { transition: Transition, provider_id: []const u8, input_digest: Digest, policy: types.Policy = .work_test_v1, operator: types.Operator = .sum_i64_v1, value: i64 };
pub const Cancel = struct { job_id: Id, session: Id, now_ms: u64 };

pub const Workflow = struct {
    jobs: [types.max_jobs]Job = undefined,
    job_count: usize = 0,
    /// Returned pointers borrow this owner and are invalidated by mutation/move.
    pub fn findJob(self: *const Workflow, id: Id) ?*const Job {
        for (self.jobs[0..self.job_count]) |*job| if (eq(job.id, id)) return job;
        return null;
    }
    pub fn findChunk(self: *const Workflow, job_id: Id, chunk_id: Id) ?*const Chunk {
        const job = self.findJob(job_id) orelse return null;
        for (job.chunks[0..job.chunk_count]) |*chunk| if (eq(chunk.id, chunk_id)) return chunk;
        return null;
    }
    fn jobIndex(self: *const Workflow, id: Id) Error!usize {
        for (self.jobs[0..self.job_count], 0..) |job, i| if (eq(job.id, id)) return i;
        return error.UnknownJob;
    }
    fn hasChunk(self: *const Workflow, id: Id) bool {
        for (self.jobs[0..self.job_count]) |job| for (job.chunks[0..job.chunk_count]) |chunk| if (eq(chunk.id, id)) return true;
        return false;
    }
    fn hasEntitlement(self: *const Workflow, id: Id) bool {
        for (self.jobs[0..self.job_count]) |job| for (job.chunks[0..job.chunk_count]) |chunk| if (eq(chunk.entitlement_id, id)) return true;
        return false;
    }
    fn hasAttempt(self: *const Workflow, id: Id) bool {
        for (self.jobs[0..self.job_count]) |job| for (job.chunks[0..job.chunk_count]) |chunk| for (chunk.attempts[0..chunk.attempt_count]) |attempt| if (eq(attempt.id, id)) return true;
        return false;
    }
    pub fn admit(self: *Workflow, input: Admission) Error!void {
        try self.validate();
        if (self.job_count == types.max_jobs) return error.JobLimit;
        for ([_]Id{ input.job_id, input.grant_id, input.source_store, input.session }) |id| try requireId(id);
        if (self.findJob(input.job_id) != null) return error.DuplicateId;
        if (input.grant_revision == 0 or input.source_revision == 0 or input.values.len == 0 or input.values.len > types.max_values) return error.InvalidInput;
        if (input.quote_units < types.min_quote_units or input.quote_units > types.max_quote_units) return error.InvalidInput;
        const count = (input.values.len + types.max_chunk_values - 1) / types.max_chunk_values;
        if (input.chunk_ids.len != count or input.entitlement_ids.len != count) return error.InvalidInput;
        if (!digestEq(try types.vectorDigest(input.values), input.input_digest)) return error.InvalidBinding;
        _ = try types.checkedSum(input.values);
        var job: Job = .{ .id = input.job_id, .grant_id = input.grant_id, .grant_revision = input.grant_revision, .source_store = input.source_store, .source_revision = input.source_revision, .input_digest = input.input_digest, .session = input.session, .admitted_ms = input.now_ms, .value_count = input.values.len, .chunk_count = count };
        @memcpy(job.values[0..input.values.len], input.values);
        for (0..count) |i| {
            try requireId(input.chunk_ids[i]);
            try requireId(input.entitlement_ids[i]);
            if (self.hasChunk(input.chunk_ids[i]) or self.hasEntitlement(input.entitlement_ids[i])) return error.DuplicateId;
            for (0..i) |j| if (eq(input.chunk_ids[i], input.chunk_ids[j]) or eq(input.entitlement_ids[i], input.entitlement_ids[j])) return error.DuplicateId;
            const offset = i * types.max_chunk_values;
            const end = @min(offset + types.max_chunk_values, input.values.len);
            _ = try types.checkedSum(input.values[offset..end]);
            job.chunks[i] = .{ .id = input.chunk_ids[i], .entitlement_id = input.entitlement_ids[i], .offset = offset, .count = end - offset, .input_digest = try types.vectorDigest(input.values[offset..end]), .quote_units = input.quote_units };
        }
        self.jobs[self.job_count] = job;
        self.job_count += 1;
    }
    /// No retry/renewal seam. The second array slot is capacity, not permission.
    pub fn lease(self: *Workflow, input: Lease) Error!Attempt {
        try self.validate();
        try requireId(input.attempt_id);
        if (self.hasAttempt(input.attempt_id)) return error.DuplicateId;
        const ji = try self.jobIndex(input.job_id);
        var job = self.jobs[ji];
        try current(&job, input.session, input.now_ms);
        const ci = try chunkIndex(&job, input.chunk_id);
        var chunk = job.chunks[ci];
        if (chunk.status != .queued or chunk.attempt_count != 0) return error.InvalidState;
        if (input.deadline_ms <= input.now_ms or input.deadline_ms > input.grant_expires_ms or input.deadline_ms - input.now_ms > types.max_lease_ms) return error.InvalidDeadline;
        const generation = std.math.add(u64, chunk.generation, 1) catch return error.GenerationOverflow;
        const attempt: Attempt = .{ .id = input.attempt_id, .chunk_id = chunk.id, .entitlement_id = chunk.entitlement_id, .input_digest = chunk.input_digest, .generation = generation, .started_ms = input.now_ms, .deadline_ms = input.deadline_ms, .session = input.session, .outbox = .{ .attempt_id = input.attempt_id, .chunk_id = chunk.id, .entitlement_id = chunk.entitlement_id, .input_digest = chunk.input_digest, .generation = generation } };
        job.revision = try nextRevision(job.revision);
        chunk.attempts[0] = attempt;
        chunk.attempt_count = 1;
        chunk.generation = generation;
        chunk.status = .leased;
        job.chunks[ci] = chunk;
        self.jobs[ji] = job;
        return attempt;
    }
    pub fn markUnknown(self: *Workflow, input: Transition) Error!void {
        try self.validate();
        const ji = try self.jobIndex(input.job_id);
        var job = self.jobs[ji];
        try current(&job, input.session, input.now_ms);
        const ci = try chunkIndex(&job, input.chunk_id);
        var chunk = job.chunks[ci];
        const ai = try attemptIndex(&chunk, input);
        var attempt = chunk.attempts[ai];
        if (input.now_ms < attempt.started_ms) return error.ClockRegression;
        if (chunk.status == .unknown and attempt.status == .unknown) return error.NoChanges;
        if (chunk.status != .leased or attempt.status != .leased) return error.InvalidState;
        job.revision = try nextRevision(job.revision);
        attempt.status = .unknown;
        attempt.outbox.status = .unknown;
        chunk.status = .unknown;
        chunk.attempts[ai] = attempt;
        job.chunks[ci] = chunk;
        self.jobs[ji] = job;
    }
    /// Matching live unknown attempts may settle; this does not post funds.
    pub fn complete(self: *Workflow, claim: Claim) Error!Completion {
        try self.validate();
        const input = claim.transition;
        const ji = try self.jobIndex(input.job_id);
        var job = self.jobs[ji];
        try current(&job, input.session, input.now_ms);
        const ci = try chunkIndex(&job, input.chunk_id);
        var chunk = job.chunks[ci];
        const ai = try attemptIndex(&chunk, input);
        var attempt = chunk.attempts[ai];
        if (input.now_ms < attempt.started_ms) return error.ClockRegression;
        if (!std.mem.eql(u8, claim.provider_id, &attempt.provider_id) or !digestEq(claim.input_digest, attempt.input_digest) or claim.policy != attempt.policy or claim.operator != attempt.operator) return error.InvalidBinding;
        if (attempt.status == .accepted) return if (attempt.result.? == claim.value) .replayed else error.Conflict;
        if (input.now_ms >= attempt.deadline_ms) return error.ExpiredAttempt;
        if ((chunk.status != .leased and chunk.status != .unknown) or (attempt.status != .leased and attempt.status != .unknown)) return error.InvalidState;
        if (claim.value != try types.checkedSum(job.values[chunk.offset..][0..chunk.count])) return error.WrongResult;
        job.revision = try nextRevision(job.revision);
        attempt.status = .accepted;
        attempt.outbox.status = .accepted;
        attempt.result = claim.value;
        chunk.status = .accepted;
        chunk.attempts[ai] = attempt;
        job.chunks[ci] = chunk;
        self.jobs[ji] = job;
        return .accepted;
    }
    /// Service releases only queued holds; leased/unknown holds stay unresolved.
    pub fn cancel(self: *Workflow, input: Cancel) Error!void {
        try self.validate();
        const ji = try self.jobIndex(input.job_id);
        var job = self.jobs[ji];
        try current(&job, input.session, input.now_ms);
        var changed = false;
        for (job.chunks[0..job.chunk_count]) |*chunk| switch (chunk.status) {
            .queued => {
                chunk.status = .cancelled;
                changed = true;
            },
            .leased => {
                if (input.now_ms < chunk.attempts[0].started_ms) return error.ClockRegression;
                chunk.status = .unknown;
                chunk.attempts[0].status = .unknown;
                chunk.attempts[0].outbox.status = .unknown;
                changed = true;
            },
            .unknown, .accepted, .cancelled => {},
        };
        if (!changed) return error.NoChanges;
        job.revision = try nextRevision(job.revision);
        self.jobs[ji] = job;
    }
    /// Validate occupied prefixes only, including relationships and exact oracles.
    pub fn validate(self: *const Workflow) Error!void {
        if (self.job_count > types.max_jobs) return error.JobLimit;
        for (self.jobs[0..self.job_count], 0..) |job, ji| {
            for ([_]Id{ job.id, job.grant_id, job.source_store, job.session }) |id| try requireId(id);
            if (job.revision == 0 or job.grant_revision == 0 or job.source_revision == 0 or job.value_count == 0 or job.value_count > types.max_values) return error.InvalidInput;
            if (job.chunk_count != (job.value_count + types.max_chunk_values - 1) / types.max_chunk_values) return error.InvalidInput;
            if (!digestEq(job.input_digest, try types.vectorDigest(job.values[0..job.value_count]))) return error.InvalidBinding;
            _ = try types.checkedSum(job.values[0..job.value_count]);
            for (self.jobs[0..ji]) |prior| if (eq(job.id, prior.id)) return error.DuplicateId;
            for (job.chunks[0..job.chunk_count], 0..) |chunk, ci| {
                try requireId(chunk.id);
                try requireId(chunk.entitlement_id);
                const offset = ci * types.max_chunk_values;
                if (chunk.offset != offset or chunk.count != @min(types.max_chunk_values, job.value_count - offset) or chunk.quote_units < types.min_quote_units or chunk.quote_units > types.max_quote_units) return error.InvalidInput;
                const values = job.values[offset..][0..chunk.count];
                const sum = try types.checkedSum(values);
                if (!digestEq(chunk.input_digest, try types.vectorDigest(values))) return error.InvalidBinding;
                // Version1 has no proof-of-no-dispatch retry API: reject unreachable second attempts.
                if (chunk.attempt_count > 1) return error.InvalidState;
                if (chunk.attempt_count == 0) {
                    if (chunk.generation != 0 or (chunk.status != .queued and chunk.status != .cancelled)) return error.InvalidState;
                } else {
                    const a = chunk.attempts[0];
                    try requireId(a.id);
                    if (chunk.generation != 1 or a.generation != chunk.generation or !eq(a.chunk_id, chunk.id) or !eq(a.entitlement_id, chunk.entitlement_id) or !eq(a.session, job.session) or !digestEq(a.input_digest, chunk.input_digest) or a.policy != job.policy or a.operator != job.operator or !std.mem.eql(u8, &a.provider_id, provider)) return error.InvalidBinding;
                    if (a.started_ms < job.admitted_ms or a.deadline_ms <= a.started_ms or a.deadline_ms - a.started_ms > types.max_lease_ms) return error.InvalidDeadline;
                    if (!eq(a.outbox.attempt_id, a.id) or !eq(a.outbox.chunk_id, chunk.id) or !eq(a.outbox.entitlement_id, chunk.entitlement_id) or a.outbox.generation != a.generation or !digestEq(a.outbox.input_digest, a.input_digest)) return error.InvalidBinding;
                    switch (chunk.status) {
                        .leased => if (a.status != .leased or a.outbox.status != .pending or a.result != null) return error.InvalidState,
                        .unknown => if (a.status != .unknown or a.outbox.status != .unknown or a.result != null) return error.InvalidState,
                        .accepted => if (a.status != .accepted or a.outbox.status != .accepted or a.result == null or a.result.? != sum) return error.InvalidState,
                        .queued, .cancelled => return error.InvalidState,
                    }
                }
                for (self.jobs[0 .. ji + 1], 0..) |prior, pji| for (prior.chunks[0..if (pji == ji) ci else prior.chunk_count]) |pc| {
                    if (eq(chunk.id, pc.id) or eq(chunk.entitlement_id, pc.entitlement_id)) return error.DuplicateId;
                    if (chunk.attempt_count != 0 and pc.attempt_count != 0 and eq(chunk.attempts[0].id, pc.attempts[0].id)) return error.DuplicateId;
                };
            }
        }
    }
};
fn eq(a: Id, b: Id) bool {
    return std.mem.eql(u8, &a, &b);
}
fn digestEq(a: Digest, b: Digest) bool {
    return std.mem.eql(u8, &a, &b);
}
fn requireId(id: Id) Error!void {
    if (!types.validId(id)) return error.InvalidId;
}
fn current(job: *const Job, session: Id, now: u64) Error!void {
    if (!eq(job.session, session)) return error.Quarantined;
    if (now < job.admitted_ms) return error.ClockRegression;
}
fn nextRevision(value: u64) Error!u64 {
    return std.math.add(u64, value, 1) catch error.RevisionOverflow;
}
fn chunkIndex(job: *const Job, id: Id) Error!usize {
    for (job.chunks[0..job.chunk_count], 0..) |chunk, i| if (eq(chunk.id, id)) return i;
    return error.UnknownChunk;
}
fn attemptIndex(chunk: *const Chunk, input: Transition) Error!usize {
    for (chunk.attempts[0..chunk.attempt_count], 0..) |attempt, i| if (eq(attempt.id, input.attempt_id)) {
        if (attempt.generation != input.generation) return error.InvalidBinding;
        return i;
    };
    return error.UnknownAttempt;
}
