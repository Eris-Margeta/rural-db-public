const std = @import("std");
const queue = @import("rural").service_commit_queue;
const Io = std.Io;

fn deadline(io: Io) Io.Clock.Timestamp {
    return .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(10) });
}

fn job(io: Io, kind: queue.Kind, bytes: usize, context: ?*anyopaque) queue.Job {
    return .{ .kind = kind, .bytes = bytes, .deadline = deadline(io), .context = context };
}

const Result = struct { order: usize = 0, group: usize = 0 };
const Recorder = struct {
    io: Io,
    entered: [3]Io.Event = .{ .unset, .unset, .unset },
    release: [3]Io.Event = .{ .unset, .unset, .unset },
    block_groups: usize = 0,
    groups: usize = 0,
    order: usize = 0,
    sizes: [64]usize = @splat(0),
    kinds: [64]queue.Kind = @splat(.document),

    fn handler(self: *Recorder) queue.Handler {
        return .{ .context = self, .run = run };
    }

    fn run(raw: ?*anyopaque, jobs: []const *queue.Job) void {
        const self: *Recorder = @ptrCast(@alignCast(raw.?));
        const group = self.groups;
        self.groups += 1;
        self.sizes[group] = jobs.len;
        self.kinds[group] = jobs[0].kind;
        if (group < self.block_groups) {
            self.entered[group].set(self.io);
            self.release[group].waitUncancelable(self.io);
        }
        for (jobs) |item| {
            const result: *Result = @ptrCast(@alignCast(item.context.?));
            self.order += 1;
            result.* = .{ .order = self.order, .group = group + 1 };
        }
    }
};

const Submission = struct {
    queue_ptr: *queue.Queue,
    io: Io,
    job_ptr: *queue.Job,
    handler: queue.Handler,

    fn run(self: *Submission) anyerror!void {
        return self.queue_ptr.submit(self.io, self.job_ptr, self.handler);
    }
};

fn waitPending(q: *queue.Queue, io: Io, n: usize) !void {
    const end = Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(3) });
    while (q.status(io).pending_jobs != n) {
        if (Io.Clock.Timestamp.compare(.now(io, .awake), .gte, end)) return error.TestTimeout;
        try Io.sleep(io, .fromMilliseconds(1), .awake);
    }
}

fn releaseAfter(io: Io, event: *Io.Event) !void {
    try Io.sleep(io, .fromMilliseconds(20), .awake);
    event.set(io);
}

test "queue rejects expired oversized duplicate and mismatched handler without effects" {
    const io = std.testing.io;
    var q: queue.Queue = .{};
    var recorder: Recorder = .{ .io = io };
    var value: Result = .{};
    var expired_job = job(io, .document, 1, &value);
    expired_job.deadline = Io.Clock.Timestamp.now(io, .awake);
    try std.testing.expectError(error.DeadlineExceeded, q.submit(io, &expired_job, recorder.handler()));
    var oversized = job(io, .document, queue.max_bytes + 1, &value);
    try std.testing.expectError(error.BodyTooLarge, q.submit(io, &oversized, recorder.handler()));
    try std.testing.expectEqual(@as(usize, 0), q.status(io).pending_jobs);

    var first = job(io, .document, 3, &value);
    try q.submit(io, &first, recorder.handler());
    try std.testing.expectEqual(@as(usize, 1), value.order);
    try std.testing.expectError(error.JobAlreadySubmitted, q.submit(io, &first, recorder.handler()));
    var other: Recorder = .{ .io = io };
    var second = job(io, .document, 1, &value);
    try std.testing.expectError(error.HandlerMismatch, q.submit(io, &second, other.handler()));
    try q.submit(io, &second, recorder.handler());
    try std.testing.expectEqual(@as(usize, 2), value.order);
    for (0..48) |_| {
        var fresh = job(io, .document, 1, &value);
        try q.submit(io, &fresh, recorder.handler());
        try std.testing.expectEqual(@as(usize, 0), q.status(io).pending_jobs);
    }
    try std.testing.expectEqual(@as(usize, 50), value.order);
    q.assertDrained(io);
    q.close(io);
    var later = job(io, .document, 1, &value);
    try std.testing.expectError(error.Closed, q.submit(io, &later, recorder.handler()));
    q.assertDrained(io);
}

test "pending byte cap and expired queued job do not enter handler" {
    var runtime: Io.Threaded = .init(std.testing.allocator, .{ .concurrent_limit = .limited(5) });
    defer runtime.deinit();
    const io = runtime.io();
    var q: queue.Queue = .{};
    var recorder: Recorder = .{ .io = io, .block_groups = 1 };
    var results: [3]Result = @splat(.{});
    var active = job(io, .document, 0, &results[0]);
    var charged = job(io, .document, queue.max_bytes, &results[1]);
    charged.deadline = .fromNow(io, .{ .clock = .awake, .raw = .fromMilliseconds(60) });
    var refused = job(io, .document, 1, &results[2]);
    var first: Submission = .{ .queue_ptr = &q, .io = io, .job_ptr = &active, .handler = recorder.handler() };
    var second: Submission = .{ .queue_ptr = &q, .io = io, .job_ptr = &charged, .handler = recorder.handler() };
    var leader = try io.concurrent(Submission.run, .{&first});
    errdefer {
        recorder.release[0].set(io);
        leader.cancel(io) catch {};
    }
    defer recorder.release[0].set(io);
    recorder.entered[0].waitUncancelable(io);
    var pending = try io.concurrent(Submission.run, .{&second});
    errdefer {
        recorder.release[0].set(io);
        pending.cancel(io) catch {};
    }
    try waitPending(&q, io, 1);
    try std.testing.expectEqual(@as(usize, queue.max_bytes), q.status(io).pending_bytes);
    try std.testing.expectError(error.QueueFull, q.submit(io, &refused, recorder.handler()));
    try charged.deadline.wait(io);
    recorder.release[0].set(io);
    try leader.await(io);
    try std.testing.expectError(error.DeadlineExceeded, pending.await(io));
    try std.testing.expectEqual(@as(usize, 1), recorder.groups);
    try std.testing.expectEqual(@as(usize, 0), results[1].order);
    try q.submit(io, &refused, recorder.handler());
    try std.testing.expectEqual(@as(usize, 2), results[2].order);
    q.assertDrained(io);
}

test "caller-led FIFO groups documents before barriers and publishes results" {
    var runtime: Io.Threaded = .init(std.testing.allocator, .{ .concurrent_limit = .limited(8) });
    defer runtime.deinit();
    const io = runtime.io();
    var q: queue.Queue = .{};
    var recorder: Recorder = .{ .io = io, .block_groups = 1 };
    var results: [5]Result = @splat(.{});
    var jobs = [_]queue.Job{
        job(io, .document, 1, &results[0]),
        job(io, .document, 1, &results[1]),
        job(io, .document, 1, &results[2]),
        job(io, .barrier, 1, &results[3]),
        job(io, .document, 1, &results[4]),
    };
    var submits: [5]Submission = undefined;
    for (&submits, &jobs) |*s, *j| s.* = .{ .queue_ptr = &q, .io = io, .job_ptr = j, .handler = recorder.handler() };
    var futures: [5]Io.Future(anyerror!void) = undefined;
    var spawned: usize = 0;
    errdefer {
        recorder.release[0].set(io);
        for (futures[0..spawned]) |*future| future.cancel(io) catch {};
    }
    futures[0] = try io.concurrent(Submission.run, .{&submits[0]});
    spawned = 1;
    defer recorder.release[0].set(io);
    recorder.entered[0].waitUncancelable(io);
    for (1..5) |i| {
        futures[i] = try io.concurrent(Submission.run, .{&submits[i]});
        spawned += 1;
        try waitPending(&q, io, i);
    }
    try std.testing.expectEqual(@as(usize, 4), q.status(io).pending_bytes);
    recorder.release[0].set(io);
    for (&futures) |*future| try future.await(io);
    try std.testing.expectEqual(@as(usize, 4), recorder.groups);
    try std.testing.expectEqualSlices(usize, &.{ 1, 2, 1, 1 }, recorder.sizes[0..4]);
    try std.testing.expectEqual(queue.Kind.barrier, recorder.kinds[2]);
    for (results, 1..) |result, index| try std.testing.expectEqual(index, result.order);
    q.assertDrained(io);
}

test "pending caps cancellation and close release charges without aborting active work" {
    var runtime: Io.Threaded = .init(std.testing.allocator, .{ .concurrent_limit = .limited(40) });
    defer runtime.deinit();
    const io = runtime.io();
    var q: queue.Queue = .{};
    var recorder: Recorder = .{ .io = io, .block_groups = 1 };
    var result: [34]Result = @splat(.{});
    var jobs: [34]queue.Job = undefined;
    var submissions: [33]Submission = undefined;
    for (&jobs, &result) |*j, *r| j.* = job(io, .document, 1, r);
    for (&submissions, jobs[0..33]) |*s, *j| s.* = .{ .queue_ptr = &q, .io = io, .job_ptr = j, .handler = recorder.handler() };
    var futures: [33]Io.Future(anyerror!void) = undefined;
    var spawned: usize = 0;
    errdefer {
        recorder.release[0].set(io);
        for (futures[0..spawned]) |*future| future.cancel(io) catch {};
    }
    futures[0] = try io.concurrent(Submission.run, .{&submissions[0]});
    spawned = 1;
    defer recorder.release[0].set(io);
    recorder.entered[0].waitUncancelable(io);
    for (1..33) |i| {
        futures[i] = try io.concurrent(Submission.run, .{&submissions[i]});
        spawned += 1;
        try waitPending(&q, io, i);
    }
    try std.testing.expectEqual(@as(usize, queue.max_jobs), q.status(io).pending_jobs);
    try std.testing.expectError(error.QueueFull, q.submit(io, &jobs[33], recorder.handler()));
    try std.testing.expectError(error.Canceled, futures[16].cancel(io));
    try waitPending(&q, io, 31);
    try std.testing.expectEqual(@as(usize, 31), q.status(io).pending_bytes);
    q.close(io);
    try std.testing.expectEqual(@as(usize, 0), q.status(io).pending_jobs);
    recorder.release[0].set(io);
    try futures[0].await(io);
    for (1..33) |i| if (i != 16) try std.testing.expectError(error.Closed, futures[i].await(io));
    try std.testing.expectEqual(@as(usize, 1), result[0].order);
    q.assertDrained(io);
}

test "admitted follower and leader cancellation drain callback before return" {
    var runtime: Io.Threaded = .init(std.testing.allocator, .{ .concurrent_limit = .limited(8) });
    defer runtime.deinit();
    const io = runtime.io();
    var q: queue.Queue = .{};
    var recorder: Recorder = .{ .io = io, .block_groups = 2 };
    var results: [3]Result = @splat(.{});
    var jobs = [_]queue.Job{ job(io, .document, 1, &results[0]), job(io, .document, 1, &results[1]), job(io, .document, 1, &results[2]) };
    var submits: [3]Submission = undefined;
    for (&submits, &jobs) |*s, *j| s.* = .{ .queue_ptr = &q, .io = io, .job_ptr = j, .handler = recorder.handler() };
    var leader = try io.concurrent(Submission.run, .{&submits[0]});
    errdefer {
        recorder.release[0].set(io);
        recorder.release[1].set(io);
        leader.cancel(io) catch {};
    }
    defer recorder.release[0].set(io);
    defer recorder.release[1].set(io);
    recorder.entered[0].waitUncancelable(io);
    var next = try io.concurrent(Submission.run, .{&submits[1]});
    errdefer {
        recorder.release[0].set(io);
        recorder.release[1].set(io);
        next.cancel(io) catch {};
    }
    try waitPending(&q, io, 1);
    var follower = try io.concurrent(Submission.run, .{&submits[2]});
    errdefer {
        recorder.release[0].set(io);
        recorder.release[1].set(io);
        follower.cancel(io) catch {};
    }
    try waitPending(&q, io, 2);
    var release0 = try io.concurrent(releaseAfter, .{ io, &recorder.release[0] });
    errdefer release0.cancel(io) catch {};
    try std.testing.expectError(error.Canceled, leader.cancel(io));
    try release0.await(io);
    recorder.entered[1].waitUncancelable(io);
    try std.testing.expectEqual(@as(usize, 2), q.status(io).active_jobs);
    var release1 = try io.concurrent(releaseAfter, .{ io, &recorder.release[1] });
    errdefer release1.cancel(io) catch {};
    try std.testing.expectError(error.Canceled, follower.cancel(io));
    try release1.await(io);
    try next.await(io);
    try std.testing.expectEqual(@as(usize, 3), results[2].order);
    q.assertDrained(io);
}

test "runtime limits refuse early and shed jobs queued past the wait deadline" {
    var runtime: Io.Threaded = .init(std.testing.allocator, .{ .concurrent_limit = .limited(6) });
    defer runtime.deinit();
    const io = runtime.io();
    var q: queue.Queue = .{};
    q.setLimits(io, .{ .jobs = 2, .bytes = 1024, .max_wait_ns = 20 * std.time.ns_per_ms });
    var recorder: Recorder = .{ .io = io, .block_groups = 1 };
    var results: [5]Result = @splat(.{});
    var active = job(io, .document, 1, &results[0]);
    var waiting = [_]queue.Job{ job(io, .document, 1, &results[1]), job(io, .barrier, 1, &results[2]) };
    var leader_submission: Submission = .{ .queue_ptr = &q, .io = io, .job_ptr = &active, .handler = recorder.handler() };
    var leader = try io.concurrent(Submission.run, .{&leader_submission});
    defer recorder.release[0].set(io);
    recorder.entered[0].waitUncancelable(io);
    var submissions: [2]Submission = undefined;
    var futures: [2]Io.Future(anyerror!void) = undefined;
    for (&submissions, &futures, &waiting, 0..) |*submission, *future, *item, index| {
        submission.* = .{ .queue_ptr = &q, .io = io, .job_ptr = item, .handler = recorder.handler() };
        future.* = try io.concurrent(Submission.run, .{submission});
        try waitPending(&q, io, index + 1);
    }
    var refused = job(io, .document, 1, &results[3]);
    try std.testing.expectError(error.QueueFull, q.submit(io, &refused, recorder.handler()));
    try std.testing.expect(q.refuseEarly(io, 1));
    const hint = q.retryAfterMs(io);
    try std.testing.expect(hint >= 5 and hint <= 1000);
    try Io.sleep(io, .fromMilliseconds(40), .awake);
    recorder.release[0].set(io);
    try leader.await(io);
    for (&futures) |*future| try std.testing.expectError(error.QueueShed, future.await(io));
    const status = q.status(io);
    try std.testing.expectEqual(@as(usize, 1), recorder.groups);
    try std.testing.expectEqual(@as(u64, 1), status.admitted);
    try std.testing.expectEqual(@as(u64, 2), status.refused);
    try std.testing.expectEqual(@as(u64, 2), status.shed);
    try std.testing.expectEqual(@as(usize, 2), status.limit_jobs);
    try std.testing.expect(status.service_ewma_ns >= 40 * std.time.ns_per_ms);
    var later = job(io, .document, 1, &results[4]);
    try q.submit(io, &later, recorder.handler());
    try std.testing.expectEqual(@as(usize, 2), results[4].order);
    try std.testing.expectEqual(@as(usize, 0), results[1].order);
    q.assertDrained(io);
}
