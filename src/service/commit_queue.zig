//! Bounded caller-led scheduling only. The handler owns every database decision.
const std = @import("std");
const Io = std.Io;

/// Static cap on queued jobs; a full queue refuses with QueueFull, never drops.
/// Also bounds one admitted group, so the leader keeps it on its stack.
pub const max_jobs = 32;
/// Static cap on queued body bytes and on one job body (BodyTooLarge above it).
pub const max_bytes = 4 * 1024 * 1024;
pub const Kind = enum { document, barrier };

/// Runtime admission below the static caps. A service sets `jobs` under its
/// transport worker count so QueueFull is reachable before connection limits.
/// `max_wait_ns` sheds a still-queued job whose wait exceeds it; admitted work
/// is never shed. Zero disables wait shedding.
pub const Limits = struct {
    jobs: usize = max_jobs,
    bytes: usize = max_bytes,
    max_wait_ns: u64 = 0,
};

/// Admitted queue waits in 1 ms buckets; the last bucket collects the rest.
const wait_buckets = 257;

pub const Job = struct {
    kind: Kind,
    bytes: usize,
    deadline: Io.Clock.Timestamp,
    context: ?*anyopaque = null,

    // The submitting caller keeps this address and its context alive until return.
    next: ?*Job = null,
    state: State = .idle,
    failure: ?anyerror = null,
    enqueued: Io.Clock.Timestamp = undefined,
    /// Signaled only when this job is done or becomes the next leader, so a
    /// commit wakes its members and one successor instead of every waiter.
    wake: Io.Condition = .init,

    const State = enum { idle, queued, admitted, done };
};

pub const Handler = struct {
    context: ?*anyopaque,
    run: *const fn (?*anyopaque, []const *Job) void,
};

pub const Queue = struct {
    pub const Status = struct {
        pending_jobs: usize,
        pending_bytes: usize,
        active_jobs: usize,
        active_bytes: usize,
        closing: bool,
        limit_jobs: usize = max_jobs,
        limit_bytes: usize = max_bytes,
        max_wait_ns: u64 = 0,
        admitted: u64 = 0,
        refused: u64 = 0,
        shed: u64 = 0,
        /// Admitted queue waits: 1 ms bucket upper bounds, capped by the
        /// exact maximum, in microseconds.
        wait_p50_us: u64 = 0,
        wait_p99_us: u64 = 0,
        wait_max_us: u64 = 0,
        service_ewma_ns: u64 = 0,
    };

    mutex: Io.Mutex = .init,
    head: ?*Job = null,
    tail: ?*Job = null,
    pending_jobs: usize = 0,
    pending_bytes: usize = 0,
    active_jobs: usize = 0,
    active_bytes: usize = 0,
    closing: bool = false,
    handler: ?Handler = null,
    limits: Limits = .{},
    admitted: u64 = 0,
    refused: u64 = 0,
    shed: u64 = 0,
    waits: [wait_buckets]u64 = @splat(0),
    wait_max_us: u64 = 0,
    service_ewma_ns: u64 = 0,

    /// Clamps to the static caps. Existing queued jobs are unaffected.
    pub fn setLimits(self: *Queue, io: Io, limits: Limits) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.limits = .{ .jobs = @max(1, @min(limits.jobs, max_jobs)), .bytes = @max(1, @min(limits.bytes, max_bytes)), .max_wait_ns = limits.max_wait_ns };
    }

    /// Cheap pre-parse refusal: true (and counted) when a job of this size
    /// would be refused now. submit remains the authoritative check.
    pub fn refuseEarly(self: *Queue, io: Io, bytes: usize) bool {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        if (!self.full(bytes)) return false;
        self.refused +|= 1;
        return true;
    }

    /// Server hint: estimated time to drain the current backlog plus one job,
    /// from the measured per-job service time, clamped to 5..1000 ms.
    pub fn retryAfterMs(self: *Queue, io: Io) u64 {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const backlog: u64 = self.pending_jobs + self.active_jobs + 1;
        const estimate = (backlog *| self.service_ewma_ns + std.time.ns_per_ms - 1) / std.time.ns_per_ms;
        return std.math.clamp(estimate, 5, 1000);
    }

    fn full(self: *const Queue, bytes: usize) bool {
        return self.pending_jobs >= self.limits.jobs or bytes > self.limits.bytes -| self.pending_bytes;
    }

    fn waitedTooLong(self: *const Queue, io: Io, job: *const Job) bool {
        return self.limits.max_wait_ns != 0 and waitNs(io, job) > self.limits.max_wait_ns;
    }

    fn shedQueued(self: *Queue, job: *Job) void {
        self.unlink(job);
        job.state = .done;
        job.failure = error.QueueShed;
        self.shed +|= 1;
    }

    pub fn submit(self: *Queue, io: Io, job: *Job, handler: Handler) !void {
        try io.checkCancel();
        if (expired(io, job)) return error.DeadlineExceeded;
        if (job.bytes > max_bytes) return error.BodyTooLarge;

        try self.mutex.lock(io);
        var locked = true;
        defer if (locked) self.mutex.unlock(io);
        try io.checkCancel();
        if (job.state != .idle) return error.JobAlreadySubmitted;
        if (self.closing) return error.Closed;
        if (expired(io, job)) return error.DeadlineExceeded;
        if (self.pending_jobs == max_jobs or job.bytes > max_bytes - self.pending_bytes or self.full(job.bytes)) {
            self.refused +|= 1;
            return error.QueueFull;
        }
        if (self.handler) |registered| {
            if (registered.context != handler.context or registered.run != handler.run) return error.HandlerMismatch;
        } else self.handler = handler;

        job.state = .queued;
        job.failure = null;
        job.next = null;
        job.enqueued = .now(io, .awake);
        if (self.tail) |tail| tail.next = job else self.head = job;
        self.tail = job;
        self.pending_jobs += 1;
        self.pending_bytes += job.bytes;

        var canceled = false;
        while (true) {
            switch (job.state) {
                .done => {
                    const failure = job.failure;
                    self.mutex.unlock(io);
                    locked = false;
                    if (canceled) return error.Canceled;
                    try io.checkCancel(); // Delivery cancellation says nothing about handler effects.
                    if (failure) |err| return err;
                    return;
                },
                .queued => {
                    if (self.head == job and self.active_jobs == 0) {
                        // The oldest caller alone may admit the next FIFO prefix.
                        io.checkCancel() catch |err| {
                            self.unlink(job);
                            job.state = .done;
                            job.failure = err;
                            self.wakeLeader(io);
                            return err;
                        };
                        if (expired(io, job)) {
                            self.unlink(job);
                            job.state = .done;
                            job.failure = error.DeadlineExceeded;
                            self.wakeLeader(io);
                            return error.DeadlineExceeded;
                        }
                        if (self.waitedTooLong(io, job)) {
                            self.shedQueued(job);
                            self.wakeLeader(io);
                            return error.QueueShed;
                        }
                        // Protect the leader before admission, through callback and handoff.
                        const old_protection = io.swapCancelProtection(.blocked);
                        var group: [max_jobs]*Job = undefined;
                        var count: usize = 0;
                        const kind = job.kind;
                        var cursor = self.head;
                        while (cursor) |next| {
                            cursor = next.next;
                            if (count != 0 and (kind == .barrier or next.kind == .barrier)) break;
                            if (count != 0 and expired(io, next)) break;
                            if (count != 0 and self.waitedTooLong(io, next)) {
                                self.shedQueued(next);
                                next.wake.signal(io);
                                continue;
                            }
                            self.recordWait(io, next);
                            self.unlink(next);
                            next.state = .admitted;
                            group[count] = next;
                            count += 1;
                            self.active_bytes += next.bytes;
                        }
                        std.debug.assert(count > 0 and count <= max_jobs and self.active_bytes <= max_bytes);
                        self.active_jobs = count;
                        self.admitted +|= count;
                        self.mutex.unlock(io);
                        locked = false;

                        const started = Io.Clock.Timestamp.now(io, .awake);
                        handler.run(handler.context, group[0..count]);
                        const elapsed: u64 = @intCast(@max(started.durationTo(.now(io, .awake)).raw.nanoseconds, 0));
                        const per_job = elapsed / count;

                        self.mutex.lockUncancelable(io);
                        locked = true;
                        self.service_ewma_ns = if (self.service_ewma_ns == 0) per_job else (self.service_ewma_ns * 7 + per_job) / 8;
                        for (group[0..count]) |member| {
                            member.state = .done; // Results and completion are now visible.
                            member.wake.signal(io);
                        }
                        self.active_jobs = 0;
                        self.active_bytes = 0;
                        self.wakeLeader(io);
                        self.mutex.unlock(io);
                        locked = false;
                        _ = io.swapCancelProtection(old_protection);
                        try io.checkCancel();
                        return;
                    }
                },
                .admitted => {},
                .idle => unreachable,
            }
            if (canceled) {
                job.wake.waitUncancelable(io, &self.mutex);
            } else job.wake.wait(io, &self.mutex) catch |err| {
                // Condition.wait reacquires the mutex even on cancellation.
                if (job.state == .queued) {
                    self.unlink(job);
                    job.state = .done;
                    job.failure = err;
                    self.wakeLeader(io);
                    return err;
                }
                canceled = true; // An admitted caller must drain its owner first.
            };
        }
    }

    pub fn close(self: *Queue, io: Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        self.closing = true;
        while (self.head) |job| {
            self.unlink(job);
            job.state = .done;
            job.failure = error.Closed;
            job.wake.signal(io);
        }
    }

    /// Hands leadership to the current head once no group is active.
    fn wakeLeader(self: *Queue, io: Io) void {
        if (self.active_jobs == 0) if (self.head) |head| head.wake.signal(io);
    }

    pub fn status(self: *Queue, io: Io) Status {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return .{
            .pending_jobs = self.pending_jobs,
            .pending_bytes = self.pending_bytes,
            .active_jobs = self.active_jobs,
            .active_bytes = self.active_bytes,
            .closing = self.closing,
            .limit_jobs = self.limits.jobs,
            .limit_bytes = self.limits.bytes,
            .max_wait_ns = self.limits.max_wait_ns,
            .admitted = self.admitted,
            .refused = self.refused,
            .shed = self.shed,
            .wait_p50_us = self.waitQuantile(500),
            .wait_p99_us = self.waitQuantile(990),
            .wait_max_us = self.wait_max_us,
            .service_ewma_ns = self.service_ewma_ns,
        };
    }

    fn recordWait(self: *Queue, io: Io, job: *const Job) void {
        const micros = waitNs(io, job) / std.time.ns_per_us;
        self.waits[@intCast(@min(wait_buckets - 1, micros / std.time.us_per_ms))] +|= 1;
        self.wait_max_us = @max(self.wait_max_us, micros);
    }

    fn waitQuantile(self: *const Queue, per_mille: u64) u64 {
        var total: u64 = 0;
        for (self.waits) |count| total +|= count;
        if (total == 0) return 0;
        const rank = (total * per_mille + 999) / 1000;
        var seen: u64 = 0;
        for (self.waits, 0..) |count, bucket| {
            seen += count;
            if (seen >= rank) return @min(self.wait_max_us, (bucket + 1) * std.time.us_per_ms);
        }
        return self.wait_max_us;
    }

    /// Call only after every submitting task/transport handler has joined.
    pub fn assertDrained(self: *Queue, io: Io) void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        std.debug.assert(self.head == null and self.tail == null);
        std.debug.assert(self.pending_jobs == 0 and self.pending_bytes == 0);
        std.debug.assert(self.active_jobs == 0 and self.active_bytes == 0);
    }

    fn unlink(self: *Queue, job: *Job) void {
        var previous: ?*Job = null;
        var current = self.head;
        while (current) |candidate| : (current = candidate.next) {
            if (candidate == job) {
                if (previous) |prior| prior.next = job.next else self.head = job.next;
                if (self.tail == job) self.tail = previous;
                job.next = null;
                self.pending_jobs -= 1;
                self.pending_bytes -= job.bytes;
                return;
            }
            previous = candidate;
        }
        unreachable;
    }
};

fn waitNs(io: Io, job: *const Job) u64 {
    return @intCast(@max(job.enqueued.durationTo(.now(io, .awake)).raw.nanoseconds, 0));
}

fn expired(io: Io, job: *const Job) bool {
    return Io.Clock.Timestamp.compare(.now(io, job.deadline.clock), .gte, job.deadline);
}
