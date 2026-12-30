//! Hostile-load suite for the service commit queue, snapshot leases and
//! mandate admission (src/service/commit_queue.zig, snapshot_leases.zig,
//! mandates.zig). It sits at src/ so the leaves' relative imports stay inside
//! the module path (precedent: src/vector_binding_root_test.zig) and does NOT
//! import "rural", so no file is in two modules.
//!
//! Run: zsh scripts/zig.sh test src/u1113c_service_queue_test.zig
const std = @import("std");
const testing = std.testing;
const Io = std.Io;
const queue = @import("service/commit_queue.zig");
const leases = @import("service/snapshot_leases.zig");
const mandates = @import("service/mandates.zig");
const state = @import("engine/state.zig");
const records = @import("intent/records.zig");
const consent = @import("intent/consent.zig");
const compass = @import("intent/compass.zig");
const mandate = @import("intent/mandate.zig");

// ---------------------------------------------------------------- shared

const Counting = struct {
    parent: std.mem.Allocator,
    allocs: std.atomic.Value(usize) = .init(0),
    frees: std.atomic.Value(usize) = .init(0),
    live: std.atomic.Value(usize) = .init(0),

    fn allocator(self: *Counting) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = std.mem.Allocator.noRemap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret: usize) ?[*]u8 {
        const self: *Counting = @ptrCast(@alignCast(ctx));
        const bytes = self.parent.rawAlloc(len, alignment, ret) orelse return null;
        _ = self.allocs.fetchAdd(1, .monotonic);
        _ = self.live.fetchAdd(len, .monotonic);
        return bytes;
    }
    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ret: usize) bool {
        const self: *Counting = @ptrCast(@alignCast(ctx));
        if (!self.parent.rawResize(memory, alignment, len, ret)) return false;
        if (len >= memory.len) _ = self.live.fetchAdd(len - memory.len, .monotonic) else _ = self.live.fetchSub(memory.len - len, .monotonic);
        return true;
    }
    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret: usize) void {
        const self: *Counting = @ptrCast(@alignCast(ctx));
        _ = self.frees.fetchAdd(1, .monotonic);
        _ = self.live.fetchSub(memory.len, .monotonic);
        self.parent.rawFree(memory, alignment, ret);
    }
    fn outstanding(self: *const Counting) usize {
        return self.allocs.load(.acquire) - self.frees.load(.acquire);
    }
    fn liveBytes(self: *const Counting) usize {
        return self.live.load(.acquire);
    }
};

// ---------------------------------------------------------------- commit queue

fn farDeadline(io: Io) Io.Clock.Timestamp {
    return .fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(30) });
}

fn makeJob(io: Io, kind: queue.Kind, bytes: usize, tag: *usize) queue.Job {
    return .{ .kind = kind, .bytes = bytes, .deadline = farDeadline(io), .context = tag };
}

/// Records every job the handler saw, in handler order. Group 0 can block.
const Recorder = struct {
    io: Io,
    entered: Io.Event = .unset,
    release: Io.Event = .unset,
    block_first: bool = true,
    groups: usize = 0,
    seen: usize = 0,
    log: [256]usize = @splat(0),
    group_of: [256]usize = @splat(0),

    fn handler(self: *Recorder) queue.Handler {
        return .{ .context = self, .run = run };
    }

    fn run(raw: ?*anyopaque, jobs: []const *queue.Job) void {
        const self: *Recorder = @ptrCast(@alignCast(raw.?));
        const group = self.groups;
        self.groups += 1;
        if (group == 0 and self.block_first) {
            self.entered.set(self.io);
            self.release.waitUncancelable(self.io);
        }
        for (jobs) |item| {
            const tag: *usize = @ptrCast(@alignCast(item.context.?));
            self.log[self.seen] = tag.*;
            self.group_of[self.seen] = group;
            self.seen += 1;
        }
    }

    fn count(self: *const Recorder, tag: usize) usize {
        var n: usize = 0;
        for (self.log[0..self.seen]) |t| {
            if (t == tag) n += 1;
        }
        return n;
    }
};

const Submission = struct {
    q: *queue.Queue,
    io: Io,
    job: *queue.Job,
    handler: queue.Handler,

    fn run(self: *Submission) anyerror!void {
        return self.q.submit(self.io, self.job, self.handler);
    }
};

fn waitPending(q: *queue.Queue, io: Io, n: usize) !void {
    const end = Io.Clock.Timestamp.fromNow(io, .{ .clock = .awake, .raw = .fromSeconds(5) });
    while (q.status(io).pending_jobs != n) {
        if (Io.Clock.Timestamp.compare(.now(io, .awake), .gte, end)) return error.TestTimeout;
        try Io.sleep(io, .fromMilliseconds(1), .awake);
    }
}

/// A queue with one leader parked inside the handler, so later submissions
/// stay queued until `open` is called.
const Parked = struct {
    const cap = 64;
    q: queue.Queue = .{},
    recorder: Recorder,
    tags: [cap]usize = undefined,
    jobs: [cap]queue.Job = undefined,
    subs: [cap]Submission = undefined,
    futures: [cap]Io.Future(anyerror!void) = undefined,
    spawned: usize = 0,
    io: Io,

    fn init(self: *Parked, io: Io) void {
        self.* = .{ .recorder = .{ .io = io }, .io = io };
        for (&self.tags, 0..) |*t, i| t.* = i;
    }

    /// Starts submission `i` concurrently with the given shape.
    fn start(self: *Parked, i: usize, kind: queue.Kind, bytes: usize) !void {
        self.jobs[i] = makeJob(self.io, kind, bytes, &self.tags[i]);
        self.subs[i] = .{ .q = &self.q, .io = self.io, .job = &self.jobs[i], .handler = self.recorder.handler() };
        self.futures[i] = try self.io.concurrent(Submission.run, .{&self.subs[i]});
        self.spawned = @max(self.spawned, i + 1);
    }

    fn park(self: *Parked) !void {
        try self.start(0, .document, 1);
        self.recorder.entered.waitUncancelable(self.io);
    }

    fn open(self: *Parked) void {
        self.recorder.release.set(self.io);
    }

    /// Cleanup on any test failure path: never leave a parked thread behind.
    fn abort(self: *Parked) void {
        self.open();
        for (self.futures[0..self.spawned]) |*f| f.cancel(self.io) catch {};
    }
};

test "queue: full queue refuses with QueueFull and every admitted job runs exactly once" {
    var runtime: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(16) });
    defer runtime.deinit();
    const io = runtime.io();
    var p: Parked = undefined;
    p.init(io);
    p.q.setLimits(io, .{ .jobs = 3 });
    errdefer p.abort();
    try p.park();
    for (1..4) |i| {
        try p.start(i, .document, 1);
        try waitPending(&p.q, io, i);
    }
    var extra_tag: usize = 99;
    var extra = makeJob(io, .document, 1, &extra_tag);
    try testing.expectError(error.QueueFull, p.q.submit(io, &extra, p.recorder.handler()));
    try testing.expectEqual(@as(u64, 1), p.q.status(io).refused);
    try testing.expectEqual(@as(usize, 3), p.q.status(io).pending_jobs);
    p.open();
    for (p.futures[0..4]) |*f| try f.await(io);
    try testing.expectEqual(@as(usize, 4), p.recorder.seen);
    for (0..4) |t| try testing.expectEqual(@as(usize, 1), p.recorder.count(t));
    try testing.expectEqual(@as(usize, 0), p.recorder.count(99));
    // The refused job is untouched and can be submitted later.
    try p.q.submit(io, &extra, p.recorder.handler());
    try testing.expectEqual(@as(usize, 1), p.recorder.count(99));
    p.q.assertDrained(io);
}

test "queue: pending byte cap is explicit backpressure, not a drop" {
    var runtime: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(8) });
    defer runtime.deinit();
    const io = runtime.io();
    var p: Parked = undefined;
    p.init(io);
    p.q.setLimits(io, .{ .bytes = 10 });
    errdefer p.abort();
    try p.park();
    try p.start(1, .document, 6);
    try waitPending(&p.q, io, 1);
    try testing.expect(p.q.refuseEarly(io, 5));
    var big_tag: usize = 50;
    var big = makeJob(io, .document, 5, &big_tag);
    try testing.expectError(error.QueueFull, p.q.submit(io, &big, p.recorder.handler()));
    try testing.expect(!p.q.refuseEarly(io, 4));
    try p.start(2, .document, 4);
    try waitPending(&p.q, io, 2);
    try testing.expectEqual(@as(usize, 10), p.q.status(io).pending_bytes);
    try testing.expectEqual(@as(u64, 2), p.q.status(io).refused);
    p.open();
    for (p.futures[0..3]) |*f| try f.await(io);
    try testing.expectEqual(@as(usize, 3), p.recorder.seen);
    p.q.assertDrained(io);
}

test "queue: oversized expired and mismatched-handler jobs are refused without effects" {
    const io = testing.io;
    var q: queue.Queue = .{};
    var recorder: Recorder = .{ .io = io, .block_first = false };
    var tag: usize = 1;
    var huge = makeJob(io, .document, queue.max_bytes + 1, &tag);
    try testing.expectError(error.BodyTooLarge, q.submit(io, &huge, recorder.handler()));
    var late = makeJob(io, .document, 1, &tag);
    late.deadline = .fromNow(io, .{ .clock = .awake, .raw = .fromNanoseconds(0) });
    try testing.expectError(error.DeadlineExceeded, q.submit(io, &late, recorder.handler()));
    var ok = makeJob(io, .document, 1, &tag);
    try q.submit(io, &ok, recorder.handler());
    var other: Recorder = .{ .io = io, .block_first = false };
    var mismatched = makeJob(io, .document, 1, &tag);
    try testing.expectError(error.HandlerMismatch, q.submit(io, &mismatched, other.handler()));
    try testing.expectEqual(@as(usize, 1), recorder.seen);
    try testing.expectEqual(@as(usize, 0), other.seen);
    try testing.expect(mismatched.state == .idle);
    q.assertDrained(io);
}

test "queue: duplicate submission of one job is refused while queued and after completion" {
    var runtime: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(8) });
    defer runtime.deinit();
    const io = runtime.io();
    var p: Parked = undefined;
    p.init(io);
    errdefer p.abort();
    try p.park();
    try p.start(1, .document, 3);
    try waitPending(&p.q, io, 1);
    try testing.expectError(error.JobAlreadySubmitted, p.q.submit(io, &p.jobs[1], p.recorder.handler()));
    try testing.expectEqual(@as(usize, 1), p.q.status(io).pending_jobs);
    try testing.expectEqual(@as(usize, 3), p.q.status(io).pending_bytes);
    p.open();
    for (p.futures[0..2]) |*f| try f.await(io);
    try testing.expectError(error.JobAlreadySubmitted, p.q.submit(io, &p.jobs[1], p.recorder.handler()));
    try testing.expectEqual(@as(usize, 1), p.recorder.count(1));
    p.q.assertDrained(io);
}

test "queue: canceling a queued commit removes it, frees its charge and keeps FIFO for the rest" {
    var runtime: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(8) });
    defer runtime.deinit();
    const io = runtime.io();
    var p: Parked = undefined;
    p.init(io);
    errdefer p.abort();
    try p.park();
    for (1..5) |i| {
        try p.start(i, .document, i);
        try waitPending(&p.q, io, i);
    }
    try testing.expectError(error.Canceled, p.futures[2].cancel(io));
    try waitPending(&p.q, io, 3);
    try testing.expectEqual(@as(usize, 1 + 3 + 4), p.q.status(io).pending_bytes);
    p.open();
    try p.futures[0].await(io);
    for ([_]usize{ 1, 3, 4 }) |i| try p.futures[i].await(io);
    try testing.expectEqualSlices(usize, &.{ 0, 1, 3, 4 }, p.recorder.log[0..p.recorder.seen]);
    p.q.assertDrained(io);
}

test "queue: close fails every queued job with Closed, finishes the active one, refuses new work" {
    var runtime: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(8) });
    defer runtime.deinit();
    const io = runtime.io();
    var p: Parked = undefined;
    p.init(io);
    errdefer p.abort();
    try p.park();
    for (1..4) |i| {
        try p.start(i, .document, 1);
        try waitPending(&p.q, io, i);
    }
    p.q.close(io);
    try testing.expectEqual(@as(usize, 0), p.q.status(io).pending_jobs);
    for (1..4) |i| try testing.expectError(error.Closed, p.futures[i].await(io));
    p.open();
    try p.futures[0].await(io);
    var tag: usize = 9;
    var late = makeJob(io, .document, 1, &tag);
    try testing.expectError(error.Closed, p.q.submit(io, &late, p.recorder.handler()));
    try testing.expectEqualSlices(usize, &.{0}, p.recorder.log[0..p.recorder.seen]);
    p.q.assertDrained(io);
}

test "queue: setLimits clamps to the static caps" {
    const io = testing.io;
    var q: queue.Queue = .{};
    q.setLimits(io, .{ .jobs = 0, .bytes = 0 });
    try testing.expectEqual(@as(usize, 1), q.status(io).limit_jobs);
    try testing.expectEqual(@as(usize, 1), q.status(io).limit_bytes);
    q.setLimits(io, .{ .jobs = std.math.maxInt(usize), .bytes = std.math.maxInt(usize) });
    try testing.expectEqual(@as(usize, queue.max_jobs), q.status(io).limit_jobs);
    try testing.expectEqual(@as(usize, queue.max_bytes), q.status(io).limit_bytes);
    // An empty queue accepts exactly one maximal job.
    try testing.expect(!q.refuseEarly(io, queue.max_bytes));
    try testing.expect(q.refuseEarly(io, queue.max_bytes + 1));
}

/// Deterministic interleaving: the seed picks which of 8 clients enqueues
/// next and whether the job is a barrier. Enqueue order is forced by waiting
/// for each job to be pending before the next one starts.
fn fifoRound(io: Io, seed: u64, barriers: bool) !void {
    const clients = 8;
    const per_client = 3;
    const total = clients * per_client;
    var prng = std.Random.DefaultPrng.init(seed);
    const random = prng.random();
    var remaining: [clients]usize = @splat(per_client);
    var owner: [total + 1]usize = undefined;
    var p: Parked = undefined;
    p.init(io);
    errdefer p.abort();
    try p.park();
    owner[0] = std.math.maxInt(usize);
    var i: usize = 1;
    while (i <= total) : (i += 1) {
        var client = random.uintLessThan(usize, clients);
        while (remaining[client] == 0) client = (client + 1) % clients;
        remaining[client] -= 1;
        owner[i] = client;
        const kind: queue.Kind = if (barriers and random.uintLessThan(u8, 5) == 0) .barrier else .document;
        try p.start(i, kind, 1 + random.uintLessThan(usize, 64));
        try waitPending(&p.q, io, i);
    }
    p.open();
    for (p.futures[0 .. total + 1]) |*f| try f.await(io);
    // Global FIFO implies per-client FIFO and that no client is starved.
    try testing.expectEqual(@as(usize, total + 1), p.recorder.seen);
    for (p.recorder.log[0..p.recorder.seen], 0..) |tag, at| try testing.expectEqual(at, tag);
    var done: [clients]usize = @splat(0);
    for (p.recorder.log[1..p.recorder.seen]) |tag| done[owner[tag]] += 1;
    for (done) |n| try testing.expectEqual(@as(usize, per_client), n);
    // Barriers run alone.
    for (p.recorder.log[1..p.recorder.seen], 1..) |tag, at| {
        if (p.jobs[tag].kind != .barrier) continue;
        const g = p.recorder.group_of[at];
        for (p.recorder.group_of[0..p.recorder.seen], 0..) |other, j| if (j != at) try testing.expect(other != g);
    }
    p.q.assertDrained(io);
}

test "queue: FIFO per client and no starvation across 8 clients, 32 seeds, documents" {
    var runtime: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(32) });
    defer runtime.deinit();
    for (0..32) |seed| try fifoRound(runtime.io(), seed, false);
}

test "queue: FIFO per client and no starvation across 8 clients, 32 seeds, mixed barriers" {
    var runtime: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(32) });
    defer runtime.deinit();
    for (0..32) |seed| try fifoRound(runtime.io(), 1000 + seed, true);
}

const Burst = struct {
    q: *queue.Queue,
    io: Io,
    job: queue.Job,
    tag: usize,
    handler: queue.Handler,
    outcome: ?anyerror = null,
    returned: bool = false,

    fn run(self: *Burst) void {
        self.q.submit(self.io, &self.job, self.handler) catch |err| {
            self.outcome = err;
        };
        self.returned = true;
    }
};

const SlowRecorder = struct {
    io: Io,
    mutex: Io.Mutex = .init,
    seen: [128]u32 = @splat(0),

    fn handler(self: *SlowRecorder) queue.Handler {
        return .{ .context = self, .run = run };
    }
    fn run(raw: ?*anyopaque, jobs: []const *queue.Job) void {
        const self: *SlowRecorder = @ptrCast(@alignCast(raw.?));
        Io.sleep(self.io, .fromMicroseconds(200), .awake) catch {};
        for (jobs) |item| {
            const tag: *usize = @ptrCast(@alignCast(item.context.?));
            self.seen[tag.*] += 1;
        }
    }
};

test "queue: hostile burst of 96 submitters never loses or duplicates an accepted commit" {
    var runtime: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(100) });
    defer runtime.deinit();
    const io = runtime.io();
    var q: queue.Queue = .{};
    q.setLimits(io, .{ .jobs = 8, .bytes = 4096 });
    var recorder: SlowRecorder = .{ .io = io };
    var bursts: [96]Burst = undefined;
    var group: Io.Group = .init;
    for (&bursts, 0..) |*b, i| {
        b.* = .{ .q = &q, .io = io, .tag = i, .job = undefined, .handler = recorder.handler() };
        b.job = makeJob(io, if (i % 11 == 0) .barrier else .document, 64, &b.tag);
        group.async(io, Burst.run, .{b});
    }
    try group.await(io);
    var ok: u64 = 0;
    var full: u64 = 0;
    for (&bursts, 0..) |*b, i| {
        try testing.expect(b.returned);
        if (b.outcome) |err| {
            try testing.expectEqual(error.QueueFull, err);
            try testing.expectEqual(@as(u32, 0), recorder.seen[i]);
            full += 1;
        } else {
            try testing.expectEqual(@as(u32, 1), recorder.seen[i]);
            ok += 1;
        }
    }
    const st = q.status(io);
    try testing.expectEqual(@as(u64, 96), ok + full);
    try testing.expectEqual(ok, st.admitted);
    try testing.expectEqual(full, st.refused);
    q.assertDrained(io);
}

test "queue: a job queued past max_wait is shed with QueueShed, never run" {
    var runtime: Io.Threaded = .init(testing.allocator, .{ .concurrent_limit = .limited(8) });
    defer runtime.deinit();
    const io = runtime.io();
    var p: Parked = undefined;
    p.init(io);
    p.q.setLimits(io, .{ .max_wait_ns = 5 * std.time.ns_per_ms });
    errdefer p.abort();
    try p.park();
    try p.start(1, .document, 1);
    try waitPending(&p.q, io, 1);
    try Io.sleep(io, .fromMilliseconds(30), .awake);
    p.open();
    try p.futures[0].await(io);
    try testing.expectError(error.QueueShed, p.futures[1].await(io));
    try testing.expectEqual(@as(usize, 0), p.recorder.count(1));
    try testing.expectEqual(@as(u64, 1), p.q.status(io).shed);
    p.q.assertDrained(io);
}

// ---------------------------------------------------------------- snapshot leases

fn putValue(e: *state.Engine, key: []const u8, value: []const u8) !void {
    var s = try e.snapshot(1);
    defer s.deinit();
    const command: state.Command = .{ .batch = .{ .branch_id = 1, .expected_head = s.head, .mutations = &.{.{ .put = .{ .key = key, .value = value } }} } };
    var id: [16]u8 = .{0} ** 16;
    std.mem.writeInt(u64, id[0..8], s.head + 1, .little);
    var prepared = try e.prepare(.{ .receipt_epoch = e.receipt_epochs.active, .context = e.currentContext(), .request_id = id, .request_hash = state.Engine.hashCommand(command), .command = command });
    defer prepared.deinit();
    _ = try e.commit(&prepared);
}

test "leases: expiry with an injected clock reclaims exactly once and frees the root" {
    var counting: Counting = .{ .parent = testing.allocator };
    const a = counting.allocator();
    var engine = try state.Engine.init(a, .{});
    defer engine.deinit();
    var store = leases.Store.init(a, leases.max_per_service);
    defer store.deinit();
    const before = counting.outstanding();
    _ = try store.pin(try engine.snapshot(1), 1, 0);
    _ = try store.pin(try engine.snapshot(1), 2, 0);
    _ = try store.pin(try engine.snapshot(1), 3, 10);
    try testing.expectEqual(@as(usize, 0), store.expire(leases.ttl_ms));
    try testing.expectEqual(@as(usize, 2), store.expire(leases.ttl_ms + 1));
    try testing.expectEqual(@as(usize, 0), store.expire(leases.ttl_ms + 1));
    try testing.expectEqual(@as(usize, 1), store.expire(leases.ttl_ms + 11));
    try testing.expectEqual(@as(usize, 0), store.expire(std.math.maxInt(u64)));
    try testing.expectEqual(@as(usize, 0), store.count());
    // Only the list's own buffer remains.
    try testing.expect(counting.outstanding() <= before + 1);
}

test "leases: an expired lease cannot be renewed, revived or released" {
    var engine = try state.Engine.init(testing.allocator, .{});
    defer engine.deinit();
    var store = leases.Store.init(testing.allocator, 8);
    defer store.deinit();
    const token = try store.pin(try engine.snapshot(1), 1, 100);
    // Borrowing does not extend the lease: the deadline is fixed at pin time.
    _ = try store.borrow(token, 1, 100 + leases.ttl_ms - 1);
    _ = try store.borrow(token, 1, 100 + leases.ttl_ms);
    try testing.expectError(error.LeaseExpired, store.borrow(token, 1, 100 + leases.ttl_ms + 1));
    // A clock that steps back does not bring it back.
    try testing.expectError(error.LeaseExpired, store.borrow(token, 1, 100));
    try testing.expectError(error.UnknownLease, store.release(token, 1, 100));
    const fresh = try store.pin(try engine.snapshot(1), 1, 100);
    try testing.expect(fresh != token);
}

test "leases: 10k leases opened and dropped return memory to baseline" {
    var counting: Counting = .{ .parent = testing.allocator };
    const a = counting.allocator();
    var engine = try state.Engine.init(a, .{});
    defer engine.deinit();
    try putValue(&engine, "k", "v");
    var store = leases.Store.init(a, leases.max_per_service);
    defer store.deinit();
    var tokens: [leases.max_per_service]leases.Token = undefined;
    // Warm-up round grows the entry list to its high-water mark.
    var round: usize = 0;
    var baseline: usize = 0;
    var opened: usize = 0;
    while (round < 11) : (round += 1) {
        for (&tokens, 0..) |*t, i| {
            t.* = try store.pin(try engine.snapshot(1), i / leases.max_per_connection, 0);
        }
        opened += tokens.len;
        try testing.expectEqual(@as(usize, leases.max_per_service), store.count());
        try testing.expectError(error.LeaseLimit, store.pin(try engine.snapshot(1), 999, 0));
        if (round % 2 == 0) {
            for (tokens) |t| try store.release(t, 0, 0);
        } else {
            try testing.expectEqual(@as(usize, leases.max_per_service), store.expire(leases.ttl_ms + 1));
        }
        try testing.expectEqual(@as(usize, 0), store.count());
        if (round == 0) baseline = counting.liveBytes() else try testing.expectEqual(baseline, counting.liveBytes());
    }
    try testing.expect(opened >= 10_000);
}

test "leases: per-connection and per-service caps refuse and free the rejected snapshot" {
    var counting: Counting = .{ .parent = testing.allocator };
    const a = counting.allocator();
    var engine = try state.Engine.init(a, .{});
    defer engine.deinit();
    var store = leases.Store.init(a, 3 * leases.max_per_connection);
    defer store.deinit();
    for (0..leases.max_per_connection) |_| _ = try store.pin(try engine.snapshot(1), 7, 0);
    const before = counting.outstanding();
    for (0..100) |_| try testing.expectError(error.LeaseLimit, store.pin(try engine.snapshot(1), 7, 0));
    try testing.expectEqual(before, counting.outstanding());
    try testing.expectEqual(@as(usize, leases.max_per_connection), store.countForConnection(7));
    for (0..2 * leases.max_per_connection) |i| _ = try store.pin(try engine.snapshot(1), 100 + i, 0);
    try testing.expectError(error.LeaseLimit, store.pin(try engine.snapshot(1), 5000, 0));
    // Expiry makes room again: caps are about live leases, not history.
    try testing.expectEqual(@as(usize, 3 * leases.max_per_connection), store.expire(leases.ttl_ms + 1));
    _ = try store.pin(try engine.snapshot(1), 7, leases.ttl_ms + 1);
}

test "leases: a held lease keeps its root across commits and a checkpoint export/import" {
    var counting: Counting = .{ .parent = testing.allocator };
    const a = counting.allocator();
    {
        var engine = try state.Engine.init(a, .{});
        defer engine.deinit();
        try putValue(&engine, "doc", "old");
        var store = leases.Store.init(a, 4);
        defer store.deinit();
        const token = try store.pin(try engine.snapshot(1), 1, 0);
        try putValue(&engine, "doc", "new");
        var image = try engine.exportCheckpoint(a, 1 << 20);
        defer image.deinit();
        try putValue(&engine, "doc", "newer");
        var restored = try state.Engine.importCheckpoint(a, .{}, &image.image, 1 << 20);
        defer restored.deinit();
        const held = try store.borrow(token, 1, 10);
        try testing.expectEqualStrings("old", held.get("doc").?);
        var live = try engine.snapshot(1);
        defer live.deinit();
        try testing.expectEqualStrings("newer", live.get("doc").?);
        var back = try restored.snapshot(1);
        defer back.deinit();
        try testing.expectEqualStrings("new", back.get("doc").?);
        try store.release(token, 1, 10);
    }
    try testing.expectEqual(@as(usize, 0), counting.outstanding());
}

test "leases: tokens are unique and never reused; exhaustion refuses and frees" {
    var counting: Counting = .{ .parent = testing.allocator };
    const a = counting.allocator();
    var engine = try state.Engine.init(a, .{});
    defer engine.deinit();
    var store = leases.Store.init(a, 16);
    defer store.deinit();
    var last: leases.Token = 0;
    for (0..200) |_| {
        const t = try store.pin(try engine.snapshot(1), 1, 0);
        try testing.expect(t > last);
        last = t;
        try store.release(t, 1, 0);
    }
    store.next_token = std.math.maxInt(leases.Token);
    const final = try store.pin(try engine.snapshot(1), 1, 0);
    try testing.expectEqual(std.math.maxInt(leases.Token), final);
    const before = counting.outstanding();
    try testing.expectError(error.LeaseLimit, store.pin(try engine.snapshot(1), 1, 0));
    try testing.expectEqual(before, counting.outstanding());
    try store.release(final, 1, 0);
}

test "leases: process-scoped borrow and release can use a different connection" {
    var engine = try state.Engine.init(testing.allocator, .{});
    defer engine.deinit();
    var store = leases.Store.init(testing.allocator, 8);
    defer store.deinit();
    const token = try store.pin(try engine.snapshot(1), 1, 0);
    try testing.expectError(error.UnknownLease, store.borrow(token, 2, 0));
    _ = try store.borrowForProcess(token, 0);
    try store.release(token, 3, 0);
    try testing.expectEqual(@as(usize, 0), store.countForConnection(1));
    try testing.expectError(error.LeaseExpired, store.borrow(0, 1, 0));
    try testing.expectError(error.UnknownLease, store.release(0, 1, 0));
}

// ---------------------------------------------------------------- mandates

const day_ms: u64 = 24 * 60 * 60 * 1000;

const World = struct {
    arena: std.heap.ArenaAllocator,
    engine: state.Engine,

    fn init(a: std.mem.Allocator) !World {
        var w: World = .{ .arena = .init(a), .engine = try state.Engine.init(a, .{}) };
        errdefer w.deinit();
        try w.compassFor(.{1} ** 16, "fixture-a", consent.shared_scope);
        try w.compassFor(.{4} ** 16, "fixture-b", "personal-b");
        return w;
    }
    fn deinit(self: *World) void {
        self.engine.deinit();
        self.arena.deinit();
    }
    fn aa(self: *World) std.mem.Allocator {
        return self.arena.allocator();
    }
    fn compassFor(self: *World, id: [16]u8, owner: []const u8, context: []const u8) !void {
        var c = try compass.Compass.init(owner, context);
        try c.addPriority(.{ .name = "rest", .definition = "rest", .desired_outcome = "rest", .preferred_tradeoff = "time", .hard_boundary = "consent", .value = .unmeasured });
        c.revision = 1;
        c.disclosure = .shared_fragment;
        const cr: records.CompassRecord = .{ .id = id, .value = c };
        try putValue(&self.engine, try records.compassKey(self.aa(), cr.id), try records.encodeCompass(self.aa(), cr));
    }
    fn snap(self: *World) !state.Snapshot {
        return self.engine.snapshot(1);
    }
    fn args(self: *World, comptime fmt: []const u8, values: anytype) !std.json.ObjectMap {
        const raw = try std.fmt.allocPrint(self.aa(), fmt, values);
        return (try std.json.parseFromSliceLeaky(std.json.Value, self.aa(), raw, .{})).object;
    }
    fn createArgs(self: *World, r: consent.Record) !std.json.ObjectMap {
        return self.args("{{\"record\":{s}}}", .{try consent.encode(self.aa(), r)});
    }
    fn idArgs(self: *World, id: u8, revision: u64) !std.json.ObjectMap {
        const hex = std.fmt.bytesToHex([_]u8{id} ** 16, .lower);
        return self.args("{{\"id\":\"{s}\",\"expected_revision\":\"{d}\"}}", .{ hex[0..], revision });
    }
    /// Plans and commits mandate_create.
    fn create(self: *World, r: consent.Record, principal: []const u8, now: u64) !void {
        var s = try self.snap();
        defer s.deinit();
        const m = try mandates.plan(self.aa(), &s, &s, principal, "mandate_create", try self.createArgs(r), now);
        try putValue(&self.engine, m.create.key, m.create.value);
    }
    fn apply(self: *World, principal: []const u8, op: []const u8, id: u8, revision: u64, now: u64) !void {
        var s = try self.snap();
        defer s.deinit();
        const m = try mandates.plan(self.aa(), &s, &s, principal, op, try self.idArgs(id, revision), now);
        try putValue(&self.engine, m.put.key, m.put.value);
    }
    fn plan(self: *World, principal: []const u8, op: []const u8, args_map: std.json.ObjectMap, now: u64) !state.Mutation {
        var s = try self.snap();
        defer s.deinit();
        return mandates.plan(self.aa(), &s, &s, principal, op, args_map, now);
    }
};

/// A valid shared mandate draft owned by fixture-a on compass 01..01.
fn sharedRecord(id: u8, expires: u64) !consent.Record {
    var r: consent.Record = .{ .kind = .shared, .mandate = .{ .id = .{id} ** 16, .compass_id = .{1} ** 16, .value = try mandate.Mandate.init("fixture-a", consent.shared_scope, 1, expires) } };
    r.mandate.value.permitted_actions = "test_credit_transfer";
    r.mandate.value.permitted_evidence = "compass_summary";
    r.mandate.value.resource_ceiling = 1;
    r.mandate.value.participants[0] = "fixture-a";
    r.mandate.value.participant_count = 1;
    return r;
}

fn personalRecord(id: u8, expires: u64) !consent.Record {
    var r: consent.Record = .{ .kind = .personal, .mandate = .{ .id = .{id} ** 16, .compass_id = .{4} ** 16, .value = try mandate.Mandate.init("fixture-b", "personal-b", 1, expires) } };
    r.mandate.value.permitted_actions = "test_credit_transfer";
    r.mandate.value.permitted_evidence = "compass_summary";
    r.mandate.value.resource_ceiling = 1;
    r.mandate.value.participants[0] = "fixture-b";
    r.mandate.value.participant_count = 1;
    return r;
}

fn expectRefused(result: anytype) !void {
    if (result) |_| return error.TestExpectedError else |err| {
        if (err == error.OutOfMemory) return err;
    }
}

test "mandates: a valid shared mandate is created and both fixtures complete it" {
    var w = try World.init(testing.allocator);
    defer w.deinit();
    try w.create(try sharedRecord(2, day_ms), "fixture-a", 1);
    try w.apply("fixture-b", "mandate_consent", 2, 1, 2);
    var s = try w.snap();
    defer s.deinit();
    const got = try mandates.query(w.aa(), &s, &s, "fixture-a", "mandate_get", try w.args("{{\"id\":\"{s}\",\"view\":\"shared\"}}", .{"02020202020202020202020202020202"}), 3, null);
    try testing.expect(got.object.get("complete").?.bool);
    try testing.expect(got.object.get("eligible").?.bool);
}

test "mandates: a mandate cannot claim a wider scope, action or ceiling than its compass allows" {
    var w = try World.init(testing.allocator);
    defer w.deinit();
    // Scope outside the compass context.
    var wrong_scope = try personalRecord(5, day_ms);
    wrong_scope.mandate.value.scope_id = "everything";
    try testing.expectError(error.MandateUnavailable, w.plan("fixture-b", "mandate_create", try w.createArgs(wrong_scope), 1));
    // Compass owned by someone else.
    var foreign = try personalRecord(6, day_ms);
    foreign.mandate.compass_id = .{1} ** 16;
    try testing.expectError(error.MandateUnavailable, w.plan("fixture-b", "mandate_create", try w.createArgs(foreign), 1));
    // Ceiling above the action ceiling is not even encodable.
    var greedy = try personalRecord(7, day_ms);
    greedy.mandate.value.resource_ceiling = 1_000_000_001;
    try testing.expectError(error.InvalidConsentRecord, consent.encode(w.aa(), greedy));
    // An action outside the closed set is refused.
    var unknown = try personalRecord(8, day_ms);
    unknown.mandate.value.permitted_actions = "admin";
    try testing.expectError(error.InvalidConsentRecord, consent.encode(w.aa(), unknown));
    // Wider evidence is refused.
    var evidence = try personalRecord(9, day_ms);
    evidence.mandate.value.permitted_evidence = "everything";
    try testing.expectError(error.InvalidConsentRecord, consent.encode(w.aa(), evidence));
    // A shared mandate cannot widen its roster beyond the fixtures.
    var roster = try sharedRecord(10, day_ms);
    roster.mandate.value.participants[1] = "owner";
    roster.mandate.value.participant_count = 2;
    try testing.expectError(error.InvalidConsentRecord, consent.encode(w.aa(), roster));
}

test "mandates: a principal cannot create, consent to or retire someone else's mandate" {
    var w = try World.init(testing.allocator);
    defer w.deinit();
    try testing.expectError(error.Forbidden, w.plan("fixture-a", "mandate_create", try w.createArgs(try personalRecord(5, day_ms)), 1));
    try testing.expectError(error.Forbidden, w.plan("mallory", "mandate_create", try w.createArgs(try personalRecord(5, day_ms)), 1));
    try w.create(try personalRecord(5, day_ms), "fixture-b", 1);
    try testing.expectError(error.Forbidden, w.plan("fixture-a", "mandate_consent", try w.idArgs(5, 1), 2));
    try testing.expectError(error.Forbidden, w.plan("fixture-a", "mandate_retire", try w.idArgs(5, 1), 2));
    try testing.expectError(error.Forbidden, w.plan("fixture-a", "mandate_revoke", try w.idArgs(5, 1), 2));
    // Re-creating over an existing id: other principal Forbidden, owner RecordExists.
    var takeover = try personalRecord(5, day_ms);
    takeover.kind = .shared;
    takeover.mandate.compass_id = .{1} ** 16;
    takeover.mandate.value.owner_id = "fixture-a";
    takeover.mandate.value.scope_id = consent.shared_scope;
    takeover.mandate.value.participants[0] = "fixture-a";
    try testing.expectError(error.Forbidden, w.plan("fixture-a", "mandate_create", try w.createArgs(takeover), 2));
    try testing.expectError(error.RecordExists, w.plan("fixture-b", "mandate_create", try w.createArgs(try personalRecord(5, day_ms)), 2));
}

test "mandates: expired or over-long mandates are refused at create and at use" {
    var w = try World.init(testing.allocator);
    defer w.deinit();
    try testing.expectError(error.MandateUnavailable, w.plan("fixture-a", "mandate_create", try w.createArgs(try sharedRecord(2, 100)), 100));
    try testing.expectError(error.MandateUnavailable, w.plan("fixture-a", "mandate_create", try w.createArgs(try sharedRecord(2, 100)), 200));
    try testing.expectError(error.MandateUnavailable, w.plan("fixture-a", "mandate_create", try w.createArgs(try sharedRecord(2, 30 * day_ms + 2)), 1));
    try w.create(try sharedRecord(2, 30 * day_ms + 1), "fixture-a", 1);
    try testing.expectError(error.MandateUnavailable, w.plan("fixture-b", "mandate_consent", try w.idArgs(2, 1), 30 * day_ms + 1));
    var s = try w.snap();
    defer s.deinit();
    const got = try mandates.query(w.aa(), &s, &s, "fixture-a", "mandate_get", try w.args("{{\"id\":\"{s}\",\"view\":\"personal\"}}", .{"02020202020202020202020202020202"}), 30 * day_ms + 1, null);
    try testing.expect(!got.object.get("eligible").?.bool);
}

test "mandates: revoked and retired mandates are refused and never regain eligibility" {
    var w = try World.init(testing.allocator);
    defer w.deinit();
    try w.create(try sharedRecord(2, day_ms), "fixture-a", 1);
    try w.apply("fixture-b", "mandate_consent", 2, 1, 2);
    try w.apply("fixture-a", "mandate_retire", 2, 2, 3);
    try testing.expectError(error.NoChanges, w.plan("fixture-a", "mandate_retire", try w.idArgs(2, 3), 4));
    try testing.expectError(error.MandateUnavailable, w.plan("fixture-b", "mandate_consent", try w.idArgs(2, 3), 4));
    var s = try w.snap();
    defer s.deinit();
    const got = try mandates.query(w.aa(), &s, &s, "fixture-a", "mandate_get", try w.args("{{\"id\":\"{s}\",\"view\":\"shared\"}}", .{"02020202020202020202020202020202"}), 4, null);
    try testing.expect(!got.object.get("eligible").?.bool);
    // Revoke: once the last participant exits, consent is refused.
    try w.create(try personalRecord(5, day_ms), "fixture-b", 1);
    try w.apply("fixture-b", "mandate_revoke", 5, 1, 2);
    try testing.expectError(error.MandateUnavailable, w.plan("fixture-b", "mandate_consent", try w.idArgs(5, 2), 3));
    try testing.expectError(error.NoChanges, w.plan("fixture-b", "mandate_revoke", try w.idArgs(5, 2), 3));
}

test "mandates: per-store mandate limit and roster limit hold" {
    var w = try World.init(testing.allocator);
    defer w.deinit();
    var id: u8 = 16;
    while (id < 16 + mandates.max_mandates) : (id += 1) try w.create(try sharedRecord(id, day_ms), "fixture-a", 1);
    try testing.expectError(error.LimitExceeded, w.plan("fixture-a", "mandate_create", try w.createArgs(try sharedRecord(200, day_ms)), 1));
    var s = try w.snap();
    defer s.deinit();
    const listed = try mandates.query(w.aa(), &s, &s, "fixture-a", "mandate_list", try w.args("{{\"view\":\"personal\"}}", .{}), 1, null);
    try testing.expectEqual(@as(usize, mandates.max_mandates), listed.array.items.len);
    // Roster: a full participant list cannot grow, and duplicates are refused.
    var m = try mandate.Mandate.init("fixture-a", consent.shared_scope, 1, day_ms);
    for (0..mandate.max_participants) |i| try m.addParticipant(([_][]const u8{ "p0", "p1", "p2", "p3", "p4", "p5", "p6", "p7" })[i]);
    try testing.expectError(error.ParticipantLimit, m.addParticipant("p8"));
    var d = try mandate.Mandate.init("fixture-a", consent.shared_scope, 1, day_ms);
    try d.addParticipant("p0");
    try testing.expectError(error.DuplicateParticipant, d.addParticipant("p0"));
    // A consent from a fixture already present is NoChanges, not a second seat.
    try testing.expectError(error.NoChanges, w.plan("fixture-a", "mandate_consent", try w.idArgs(16, 1), 2));
}

test "mandates: malformed and mutated mandate bytes are refused without panic" {
    var w = try World.init(testing.allocator);
    defer w.deinit();
    const valid = try consent.encode(w.aa(), try sharedRecord(2, day_ms));
    var prng = std.Random.DefaultPrng.init(0x5eed);
    const random = prng.random();
    var buf: [512]u8 = undefined;
    var accepted: usize = 0;
    for (0..3000) |round| {
        var scratch = std.heap.ArenaAllocator.init(testing.allocator);
        defer scratch.deinit();
        const bytes: []const u8 = switch (round % 3) {
            0 => blk: {
                const len = random.uintLessThan(usize, buf.len);
                random.bytes(buf[0..len]);
                break :blk buf[0..len];
            },
            1 => blk: {
                const copy = try scratch.allocator().dupe(u8, valid);
                copy[random.uintLessThan(usize, copy.len)] = random.int(u8);
                break :blk copy;
            },
            else => valid[0..random.uintLessThan(usize, valid.len)],
        };
        if (consent.decode(scratch.allocator(), bytes)) |_| accepted += 1 else |_| {}
    }
    // Only a byte flip that happens to rewrite to an equivalent valid record may pass.
    try testing.expect(accepted < 30);
    // Garbage stored under a mandate key fails closed on every path.
    try putValue(&w.engine, try records.mandateKey(w.aa(), .{3} ** 16), "{\"format\":\"2\",\"policy\":");
    try expectRefused(w.plan("fixture-a", "mandate_consent", try w.idArgs(3, 1), 1));
    // A valid record stored under the wrong key is refused.
    try putValue(&w.engine, try records.mandateKey(w.aa(), .{9} ** 16), valid);
    try testing.expectError(error.InvalidIntentRecord, w.plan("fixture-b", "mandate_consent", try w.idArgs(9, 1), 1));
    var s = try w.snap();
    defer s.deinit();
    try expectRefused(mandates.query(w.aa(), &s, &s, "fixture-a", "mandate_list", try w.args("{{\"view\":\"personal\"}}", .{}), 1, null));
    // Deeply nested record payloads are refused before serialization.
    var deep: std.Io.Writer.Allocating = .init(w.aa());
    try deep.writer.writeAll("{\"record\":{\"format\":\"2\",\"policy\":\"self-consent/1\",\"kind\":\"shared\",\"mandate\":");
    for (0..64) |_| try deep.writer.writeAll("[");
    for (0..64) |_| try deep.writer.writeAll("]");
    try deep.writer.writeAll("}}");
    const deep_args = (try std.json.parseFromSliceLeaky(std.json.Value, w.aa(), deep.written(), .{})).object;
    try expectRefused(w.plan("fixture-a", "mandate_create", deep_args, 1));
}

test "mandates: request shape, stale revisions and unknown operations are refused" {
    var w = try World.init(testing.allocator);
    defer w.deinit();
    try w.create(try sharedRecord(2, day_ms), "fixture-a", 1);
    try testing.expectError(error.RevisionConflict, w.plan("fixture-b", "mandate_consent", try w.idArgs(2, 7), 2));
    try testing.expectError(error.InvalidRequest, w.plan("fixture-b", "mandate_consent", try w.args("{{\"id\":\"{s}\",\"expected_revision\":\"1\",\"extra\":1}}", .{"02020202020202020202020202020202"}), 2));
    try testing.expectError(error.InvalidRequest, w.plan("fixture-b", "mandate_consent", try w.args("{{\"id\":\"{s}\",\"expected_revision\":1}}", .{"02020202020202020202020202020202"}), 2));
    try expectRefused(w.plan("fixture-b", "mandate_consent", try w.args("{{\"id\":\"{s}\",\"expected_revision\":\"18446744073709551616\"}}", .{"02020202020202020202020202020202"}), 2));
    try expectRefused(w.plan("fixture-b", "mandate_consent", try w.args("{{\"id\":\"zz\",\"expected_revision\":\"1\"}}", .{}), 2));
    try testing.expectError(error.UnsupportedOperation, w.plan("fixture-b", "mandate_escalate", try w.idArgs(2, 1), 2));
    try testing.expectError(error.UnsupportedOperation, w.plan("fixture-b", "mandate_get", try w.args("{{\"id\":\"{s}\",\"view\":\"shared\"}}", .{"02020202020202020202020202020202"}), 2));
    try testing.expectError(error.Forbidden, w.plan("owner", "mandate_consent", try w.idArgs(2, 1), 2));
    var s = try w.snap();
    defer s.deinit();
    try testing.expectError(error.Forbidden, mandates.query(w.aa(), &s, &s, "owner", "mandate_list", try w.args("{{\"view\":\"shared\"}}", .{}), 1, null));
    try testing.expectError(error.InvalidRequest, mandates.query(w.aa(), &s, &s, "fixture-a", "mandate_list", try w.args("{{\"view\":\"all\"}}", .{}), 1, null));
}

test "mandates: planning never mutates the snapshot and leaks nothing" {
    var counting: Counting = .{ .parent = testing.allocator };
    {
        var w = try World.init(counting.allocator());
        defer w.deinit();
        try w.create(try sharedRecord(2, day_ms), "fixture-a", 1);
        var s = try w.snap();
        defer s.deinit();
        const head = s.head;
        const n = s.count();
        for (0..50) |_| _ = mandates.plan(w.aa(), &s, &s, "fixture-b", "mandate_consent", try w.idArgs(2, 1), 2) catch {};
        try testing.expectEqual(head, s.head);
        try testing.expectEqual(n, s.count());
    }
    try testing.expectEqual(@as(usize, 0), counting.outstanding());
}
