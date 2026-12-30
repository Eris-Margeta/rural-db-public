//! RU-05 service admission and deficit round-robin scheduling.
//!
//! The reactor serializes calls on one Queue and keeps it at a stable address.
//! Reserve credits after authentication and framing, before retaining any
//! payload. Submit only complete messages in the principal's receive order.
//! Execute returned turns outside the reactor. Keep the reservation until the
//! terminal answer (including any retained buffers) or local cleanup is done.
//! An idle reactor waits for an I/O or completion event before calling again.
//! The queue owns metadata only. The caller owns bodies and work contexts.

const std = @import("std");

pub const PrincipalId = [16]u8;
pub const max_principals = 128;
pub const max_ordinary_requests = 64;
pub const max_cleanup_requests = 8;
pub const max_turn_requests = 16;
pub const max_message_payload = 257 << 20;
const max_global_requests = max_principals * (max_ordinary_requests + max_cleanup_requests);

pub const Class = enum { control, bulk, cleanup };
pub const Group = enum { append, other };

pub const Cost = struct {
    payload: u64,
    storage: u64,

    fn service(self: Cost) u64 {
        return @max(1, self.payload);
    }
};

pub const Budget = struct {
    requests: u16,
    payload: u64,
    storage: u64,

    fn fits(self: Budget, used: Usage, cost: Cost, jumbo: bool) bool {
        return used.requests < self.requests and cost.storage <= self.storage - used.storage and
            (jumbo or cost.payload <= self.payload - used.payload);
    }
};

pub const ClassLimits = struct {
    principal: Budget,
    global: Budget,
    max_payload: u64,
};

pub const Limits = struct {
    quantum: u64 = 256 << 10,
    turn_requests: u8 = max_turn_requests,
    ordinary: Budget = .{ .requests = max_ordinary_requests, .payload = 2 << 20, .storage = 1 << 30 },
    control: ClassLimits = .{
        .principal = .{ .requests = 16, .payload = 1 << 20, .storage = 16 << 20 },
        .global = .{ .requests = 128 * 16, .payload = 64 << 20, .storage = 1 << 30 },
        .max_payload = 1 << 20,
    },
    bulk: ClassLimits = .{
        .principal = .{ .requests = max_ordinary_requests, .payload = 2 << 20, .storage = 1 << 30 },
        .global = .{ .requests = 128 * 64, .payload = 512 << 20, .storage = 16 << 30 },
        .max_payload = max_message_payload,
    },
    cleanup: ClassLimits = .{
        .principal = .{ .requests = max_cleanup_requests, .payload = 64 << 10, .storage = 1 << 20 },
        .global = .{ .requests = 128 * 8, .payload = 8 << 20, .storage = 128 << 20 },
        .max_payload = 64 << 10,
    },

    fn forClass(self: Limits, class: Class) ClassLimits {
        return switch (class) {
            .control => self.control,
            .bulk => self.bulk,
            .cleanup => self.cleanup,
        };
    }

    fn validate(self: Limits) Error!void {
        if (self.quantum == 0 or self.quantum > max_message_payload or
            self.turn_requests == 0 or self.turn_requests > max_turn_requests or
            self.ordinary.requests == 0 or self.ordinary.requests > max_ordinary_requests)
            return error.InvalidLimits;
        for ([_]Class{ .control, .bulk, .cleanup }) |class| {
            const limits = self.forClass(class);
            const cap: u16 = if (class == .cleanup) max_cleanup_requests else max_ordinary_requests;
            if (limits.principal.requests == 0 or limits.principal.requests > cap or
                limits.global.requests == 0 or limits.global.requests > max_global_requests or
                limits.max_payload > max_message_payload)
                return error.InvalidLimits;
        }
    }

    fn maxCost(self: Limits) u64 {
        return @max(1, self.control.max_payload, self.bulk.max_payload, self.cleanup.max_payload);
    }
};

pub const Error = error{
    InvalidLimits,
    InvalidEnrollment,
    UnknownPrincipal,
    RequestTooLarge,
    Backpressure,
    GlobalCapacity,
    Closed,
    IllegalClass,
    TicketExhausted,
    InvalidTicket,
    AlreadySubmitted,
    NotInFlight,
    InFlight,
    Outstanding,
};

pub const Usage = struct {
    requests: u16 = 0,
    payload: u64 = 0,
    storage: u64 = 0,

    fn add(self: *Usage, cost: Cost) void {
        self.requests += 1;
        self.payload += cost.payload;
        self.storage += cost.storage;
    }

    fn remove(self: *Usage, cost: Cost) void {
        self.requests -= 1;
        self.payload -= cost.payload;
        self.storage -= cost.storage;
    }
};

pub const Ticket = struct { owner: *Queue, index: Index, serial: u64 };
const Index = u16;

pub const Work = struct {
    ticket: Ticket,
    class: Class,
    cost: Cost,
    context: ?*anyopaque,
};

pub const Turn = struct {
    principal: PrincipalId,
    group: Group,
    items: [max_turn_requests]Work = undefined,
    count: u8 = 0,

    pub fn jobs(self: *const Turn) []const Work {
        return self.items[0..self.count];
    }
};

pub const Metrics = struct {
    /// Principal visits, including virtual deficit-only visits.
    service_turns: u64 = 0,
    granted_turns: u64 = 0,
    /// Largest wait through grant for a continuously runnable lane head.
    max_head_wait_turns: u64 = 0,
};

/// One serialized observation. Class usage includes every held reservation
/// until terminal completion or cancellation, including work in flight.
pub const Pressure = struct {
    control: Usage,
    bulk: Usage,
    cleanup: Usage,
    /// Admitted requests whose bodies or work have not been submitted.
    reserved: u16,
    /// Submitted requests awaiting dispatch, including blocked lane followers.
    queued: u16,
    /// Dispatched requests still holding credits.
    in_flight: u16,
    /// Principals with at least one runnable lane. Deficit alone does not block a lane.
    runnable_principals: usize,
    /// Largest elapsed service-visit count since a current lane head became
    /// continuously runnable. Includes virtual visits and is zero if none are ready.
    max_current_head_wait_turns: u64,
    head_wait_bound: u64,
    metrics: Metrics,
    /// Ordinary admission is closed. Work can drain and cleanup can still enter.
    closing: bool,
};

const Lane = enum {
    ordinary,
    cleanup,

    fn opposite(self: Lane) Lane {
        return if (self == .ordinary) .cleanup else .ordinary;
    }
};

fn laneFor(class: Class) Lane {
    return if (class == .cleanup) .cleanup else .ordinary;
}

const Line = struct {
    first: ?Index = null,
    last: ?Index = null,
    running: u8 = 0,
    deficit: u64 = 0,
    ready_at: ?u64 = null,

    fn runnable(self: Line) bool {
        return self.first != null and self.running == 0;
    }
};

const Principal = struct {
    id: PrincipalId,
    lines: [2]Line = @splat(.{}),
    preferred: Lane = .cleanup,
    used: [3]Usage = @splat(.{}),
    ordinary: Usage = .{},
    jumbo: bool = false,
};

const SlotState = enum { free, reserved, queued, in_flight };

const Slot = struct {
    state: SlotState = .free,
    serial: u64 = 0,
    principal: u8 = undefined,
    class: Class = undefined,
    cost: Cost = undefined,
    group: Group = undefined,
    context: ?*anyopaque = null,
    next: ?Index = null,
    previous: ?Index = null,
};

pub const Queue = struct {
    allocator: std.mem.Allocator,
    limits: Limits,
    principals: []Principal,
    slots: []Slot,
    free: ?Index,
    active: [max_principals]u8 = undefined,
    active_len: usize = 0,
    used: [3]Usage = @splat(.{}),
    // Submitted slots only. Lane running counts and class usage account for the rest.
    queued: u16 = 0,
    serial: u64 = 0,
    closing: bool = false,
    measured: Metrics = .{},

    pub fn init(a: std.mem.Allocator, enrolled: []const PrincipalId, limits: Limits) !Queue {
        try limits.validate();
        if (enrolled.len == 0 or enrolled.len > max_principals) return error.InvalidEnrollment;
        for (enrolled, 0..) |id, i| {
            for (enrolled[0..i]) |earlier| {
                if (std.mem.eql(u8, &earlier, &id)) return error.InvalidEnrollment;
            }
        }

        const principals = try a.alloc(Principal, enrolled.len);
        errdefer a.free(principals);
        for (principals, enrolled) |*p, id| p.* = .{ .id = id };
        const class_slots = @as(usize, limits.control.global.requests) +
            limits.bulk.global.requests + limits.cleanup.global.requests;
        const principal_slots = enrolled.len * (@as(usize, limits.ordinary.requests) + limits.cleanup.principal.requests);
        const slots = try a.alloc(Slot, @min(class_slots, principal_slots));
        for (slots, 0..) |*slot, i| {
            slot.* = .{ .next = if (i + 1 < slots.len) @intCast(i + 1) else null };
        }
        return .{ .allocator = a, .limits = limits, .principals = principals, .slots = slots, .free = 0 };
    }

    /// Requires terminal completion or cancellation of every reservation.
    pub fn deinit(self: *Queue) Error!void {
        for (self.used) |used| {
            if (used.requests != 0) return error.Outstanding;
        }
        self.allocator.free(self.slots);
        self.allocator.free(self.principals);
        self.* = undefined;
    }

    /// Close ordinary admission and let previously accepted work drain.
    /// The host can still reserve its independent cleanup work.
    pub fn stop(self: *Queue) void {
        self.closing = true;
    }

    fn principalIndex(self: *const Queue, id: PrincipalId) Error!u8 {
        for (self.principals, 0..) |p, i| {
            if (std.mem.eql(u8, &p.id, &id)) return @intCast(i);
        }
        return error.UnknownPrincipal;
    }

    pub fn classUsage(self: *const Queue, class: Class) Usage {
        return self.used[@intFromEnum(class)];
    }

    pub fn principalUsage(self: *const Queue, id: PrincipalId, class: Class) Error!Usage {
        return self.principals[try self.principalIndex(id)].used[@intFromEnum(class)];
    }

    /// Conservative service-visit bound for a continuously runnable lane head
    /// with a healthy reactor. In-flight work/partial bodies suspend eligibility.
    /// A large request earns a quantum each round, plus at most one visit
    /// if its principal's other lane was preferred while both were ready.
    pub fn headWaitBound(self: *const Queue) u64 {
        return @as(u64, self.principals.len) * (roundsFor(self.limits.maxCost(), self.limits.quantum) + 1);
    }

    pub fn metrics(self: *const Queue) Metrics {
        return self.measured;
    }

    /// Observe pressure without allocating, visiting slots or advancing scheduling.
    pub fn pressure(self: *const Queue) Pressure {
        const control = self.classUsage(.control);
        const bulk = self.classUsage(.bulk);
        const cleanup = self.classUsage(.cleanup);
        // The slot pool bounds the sum by max_global_requests.
        const held = control.requests + bulk.requests + cleanup.requests;
        var in_flight: u16 = 0;
        var max_wait: u64 = 0;
        for (self.principals) |principal| {
            for (principal.lines) |line| {
                in_flight += line.running;
                if (line.ready_at) |ready| {
                    max_wait = @max(max_wait, self.measured.service_turns - ready);
                }
            }
        }
        return .{
            .control = control,
            .bulk = bulk,
            .cleanup = cleanup,
            .reserved = held - self.queued - in_flight,
            .queued = self.queued,
            .in_flight = in_flight,
            .runnable_principals = self.active_len,
            .max_current_head_wait_turns = max_wait,
            .head_wait_bound = self.headWaitBound(),
            .metrics = self.measured,
            .closing = self.closing,
        };
    }

    /// The transport uses Backpressure to stop reading an enrolled principal.
    /// RequestTooLarge is a permanent refusal; GlobalCapacity is shared pressure.
    /// Neither refusal retains a payload or consumes a metadata slot.
    pub fn reserve(self: *Queue, id: PrincipalId, class: Class, cost: Cost) Error!Ticket {
        if (class == .cleanup) return error.IllegalClass;
        if (self.closing) return error.Closed;
        return self.reserveClass(id, class, cost);
    }

    /// Only the service calls this for fault/cleanup work. Do not expose this
    /// lane as an operation selected by an untrusted request.
    pub fn reserveCleanup(self: *Queue, id: PrincipalId, cost: Cost) Error!Ticket {
        return self.reserveClass(id, .cleanup, cost);
    }

    fn reserveClass(self: *Queue, id: PrincipalId, class: Class, cost: Cost) Error!Ticket {
        const principal = try self.principalIndex(id);
        const p = &self.principals[principal];
        const class_index = @intFromEnum(class);
        const limits = self.limits.forClass(class);
        const ordinary = class != .cleanup;
        const normal = self.limits.ordinary;
        const jumbo = class == .bulk and (cost.payload > limits.principal.payload or cost.payload > normal.payload);

        if (cost.payload > limits.max_payload or cost.payload > limits.global.payload or
            cost.storage > limits.global.storage or cost.storage > limits.principal.storage or
            (!jumbo and cost.payload > limits.principal.payload) or
            (ordinary and (cost.storage > normal.storage or (!jumbo and cost.payload > normal.payload))))
            return error.RequestTooLarge;

        if (ordinary and (p.jumbo or (jumbo and p.ordinary.requests != 0) or
            !normal.fits(p.ordinary, cost, jumbo)))
            return error.Backpressure;
        if (!limits.principal.fits(p.used[class_index], cost, jumbo)) return error.Backpressure;
        if (!limits.global.fits(self.used[class_index], cost, false)) return error.GlobalCapacity;

        const index = self.free orelse return error.GlobalCapacity;
        const serial = std.math.add(u64, self.serial, 1) catch return error.TicketExhausted;
        const slot = &self.slots[index];
        self.free = slot.next;
        self.serial = serial;
        slot.* = .{ .state = .reserved, .serial = serial, .principal = principal, .class = class, .cost = cost };
        self.used[class_index].add(cost);
        p.used[class_index].add(cost);
        if (ordinary) {
            p.ordinary.add(cost);
            p.jumbo = jumbo;
        }
        return .{ .owner = self, .index = index, .serial = serial };
    }

    /// Move a complete message into its principal's ordered lane.
    /// The context must live through dispatch or cancellation.
    pub fn submit(self: *Queue, ticket: Ticket, group: Group, context: ?*anyopaque) Error!void {
        const slot = try self.slotFor(ticket);
        if (slot.state != .reserved) return error.AlreadySubmitted;
        if (slot.class == .cleanup and group == .append) return error.IllegalClass;

        const principal = slot.principal;
        const line = &self.principals[principal].lines[@intFromEnum(laneFor(slot.class))];
        slot.state = .queued;
        self.queued += 1;
        slot.group = group;
        slot.context = context;
        slot.previous = line.last;
        if (line.last) |last| self.slots[last].next = ticket.index else line.first = ticket.index;
        line.last = ticket.index;
        self.refresh(principal);
    }

    /// Cancel only work not yet dispatched. Even on disconnect, in-flight
    /// work stays charged until its execution/answer lifetime has ended.
    pub fn cancel(self: *Queue, ticket: Ticket) Error!?*anyopaque {
        const slot = try self.slotFor(ticket);
        if (slot.state == .in_flight) return error.InFlight;
        const principal = slot.principal;
        const context = slot.context;
        if (slot.state == .queued) {
            self.queued -= 1;
            const line = &self.principals[principal].lines[@intFromEnum(laneFor(slot.class))];
            if (line.first == ticket.index) line.ready_at = null;
            self.unlink(line, slot);
        }
        self.release(ticket.index, slot);
        self.refresh(principal);
        return context;
    }

    /// Complete a dispatched reservation exactly once.
    pub fn finish(self: *Queue, ticket: Ticket) Error!void {
        const slot = try self.slotFor(ticket);
        if (slot.state != .in_flight) return error.NotInFlight;
        const principal = slot.principal;
        const line = &self.principals[principal].lines[@intFromEnum(laneFor(slot.class))];
        line.running -= 1;
        self.release(ticket.index, slot);
        self.refresh(principal);
    }

    fn slotFor(self: *Queue, ticket: Ticket) Error!*Slot {
        if (ticket.owner != self or ticket.index >= self.slots.len) return error.InvalidTicket;
        const slot = &self.slots[ticket.index];
        if (slot.state == .free or slot.serial != ticket.serial) return error.InvalidTicket;
        return slot;
    }

    fn release(self: *Queue, index: Index, slot: *Slot) void {
        const p = &self.principals[slot.principal];
        const class = @intFromEnum(slot.class);
        self.used[class].remove(slot.cost);
        p.used[class].remove(slot.cost);
        if (slot.class != .cleanup) {
            p.ordinary.remove(slot.cost);
            if (p.ordinary.requests == 0) p.jumbo = false;
        }
        slot.* = .{ .next = self.free };
        self.free = index;
    }

    fn unlink(self: *Queue, line: *Line, slot: *Slot) void {
        if (slot.previous) |previous| self.slots[previous].next = slot.next else line.first = slot.next;
        if (slot.next) |next| self.slots[next].previous = slot.previous else line.last = slot.previous;
        slot.previous = null;
        slot.next = null;
    }

    fn refresh(self: *Queue, principal: u8) void {
        const p = &self.principals[principal];
        var ready = false;
        for (&p.lines) |*line| {
            if (line.runnable()) {
                ready = true;
                if (line.ready_at == null) line.ready_at = self.measured.service_turns;
            } else {
                line.ready_at = null;
                if (line.first == null) line.deficit = 0;
            }
        }

        const known = std.mem.indexOfScalar(u8, self.active[0..self.active_len], principal);
        if (ready and known == null) {
            self.active[self.active_len] = principal;
            self.active_len += 1;
        } else if (!ready and known != null) {
            const i = known.?;
            std.mem.copyForwards(u8, self.active[i .. self.active_len - 1], self.active[i + 1 .. self.active_len]);
            self.active_len -= 1;
        }
    }

    fn roundsFor(cost: u64, quantum: u64) u64 {
        return 1 + (cost - 1) / quantum;
    }

    fn needed(self: *const Queue, line: Line) u64 {
        if (!line.runnable()) return std.math.maxInt(u64);
        const cost = self.slots[line.first.?].cost.service();
        return roundsFor(@max(1, cost -| line.deficit), self.limits.quantum);
    }

    fn canGrant(self: *const Queue, line: Line) bool {
        return line.runnable() and self.slots[line.first.?].cost.service() <= line.deficit;
    }

    /// Returns null when no work is dispatchable, including when all heads
    /// await bodies or earlier turns. At most one bounded visit per principal
    /// is simulated explicitly. Grantless whole rounds are skipped in O(P).
    pub fn takeTurn(self: *Queue) ?Turn {
        if (self.active_len == 0) return null;
        const active = self.active[0..self.active_len];
        var winner: usize = 0;
        var rounds: u64 = std.math.maxInt(u64);
        for (active, 0..) |principal, i| {
            const p = &self.principals[principal];
            const earliest = @min(self.needed(p.lines[0]), self.needed(p.lines[1]));
            if (earliest < rounds) {
                winner = i;
                rounds = earliest;
            }
        }

        // Every runnable lane earns a quantum on that principal's visit.
        // Entries after the winner have yet to be visited in the last round.
        const skipped = rounds - 1;
        for (active, 0..) |principal, i| {
            const visits = skipped + @intFromBool(i <= winner);
            const earned = visits *| self.limits.quantum;
            for (&self.principals[principal].lines) |*line| {
                // A turn may pack several small requests up to one quantum.
                const cap = @max(self.limits.maxCost(), self.limits.quantum);
                if (line.runnable()) line.deficit = @min(cap, line.deficit +| earned);
            }
        }
        self.measured.service_turns +|= skipped * active.len + winner + 1;
        self.measured.granted_turns +|= 1;

        const principal = active[winner];
        if (winner + 1 != active.len) std.mem.rotate(u8, active, winner + 1);
        const p = &self.principals[principal];
        const lane = if (self.canGrant(p.lines[@intFromEnum(p.preferred)])) p.preferred else p.preferred.opposite();
        const line = &p.lines[@intFromEnum(lane)];
        std.debug.assert(self.canGrant(line.*));
        p.preferred = lane.opposite();
        self.measured.max_head_wait_turns = @max(
            self.measured.max_head_wait_turns,
            self.measured.service_turns - line.ready_at.?,
        );
        const turn = self.grant(principal, line);
        self.refresh(principal);
        return turn;
    }

    fn grant(self: *Queue, principal: u8, line: *Line) Turn {
        var turn: Turn = .{
            .principal = self.principals[principal].id,
            .group = self.slots[line.first.?].group,
        };
        var service: u64 = 0;
        while (line.first) |index| {
            const slot = &self.slots[index];
            const cost = slot.cost.service();
            if (turn.count == self.limits.turn_requests or slot.group != turn.group or
                cost > line.deficit or (turn.count != 0 and cost > self.limits.quantum -| service))
                break;
            service += cost;
            line.deficit -= cost;
            self.unlink(line, slot);
            slot.state = .in_flight;
            self.queued -= 1;
            turn.items[turn.count] = .{
                .ticket = .{ .owner = self, .index = index, .serial = slot.serial },
                .class = slot.class,
                .cost = slot.cost,
                .context = slot.context,
            };
            turn.count += 1;
        }
        std.debug.assert(turn.count != 0);
        line.running = turn.count;
        return turn;
    }
};

const testing = std.testing;

fn enqueue(queue: *Queue, id: PrincipalId, class: Class, payload: u64, group: Group) !Ticket {
    const ticket = try queue.reserve(id, class, .{ .payload = payload, .storage = 0 });
    errdefer _ = queue.cancel(ticket) catch unreachable;
    try queue.submit(ticket, group, null);
    return ticket;
}

fn finishTurn(queue: *Queue, turn: Turn) !void {
    for (turn.jobs()) |job| try queue.finish(job.ticket);
}

test "transaction queue one turn per principal with 128 enrolled and a greedy producer" {
    var memory = std.heap.ArenaAllocator.init(testing.allocator);
    defer memory.deinit();
    var ids: [max_principals]PrincipalId = undefined;
    for (&ids, 0..) |*id, i| id.* = @splat(@intCast(i));
    var queue = try Queue.init(memory.allocator(), &ids, .{});

    for (0..32) |_| _ = try enqueue(&queue, ids[0], .bulk, 1, .append);
    for (ids[1..]) |id| _ = try enqueue(&queue, id, .control, 4, .other);

    const greedy_first = queue.takeTurn().?;
    try testing.expectEqual(ids[0], greedy_first.principal);
    try testing.expectEqual(@as(usize, 16), greedy_first.jobs().len);
    try finishTurn(&queue, greedy_first);
    for (ids[1..]) |id| {
        // The greedy principal keeps adding work, regardless of connection.
        const more = try enqueue(&queue, ids[0], .bulk, 1, .append);
        const turn = queue.takeTurn().?;
        try testing.expectEqual(id, turn.principal);
        try finishTurn(&queue, turn);
        // Keep its backlog below the admission limit while leaving it active.
        _ = try queue.cancel(more);
    }
    const greedy_second = queue.takeTurn().?;
    try testing.expectEqual(ids[0], greedy_second.principal);
    try testing.expectEqual(@as(usize, 16), greedy_second.jobs().len);
    try finishTurn(&queue, greedy_second);
    try testing.expect(queue.takeTurn() == null);
    try testing.expectEqual(@as(u64, 129), queue.metrics().service_turns);
    try testing.expect(queue.metrics().max_head_wait_turns <= queue.headWaitBound());
    try queue.deinit();
}

test "transaction queue large head earns deficit despite small arrivals" {
    var memory = std.heap.ArenaAllocator.init(testing.allocator);
    defer memory.deinit();
    const ids = [_]PrincipalId{ @splat(1), @splat(2) };
    var queue = try Queue.init(memory.allocator(), &ids, .{ .quantum = 4 });
    _ = try enqueue(&queue, ids[0], .bulk, 17, .append);
    _ = try enqueue(&queue, ids[1], .control, 4, .other);
    for (0..4) |_| {
        const small = queue.takeTurn().?;
        try testing.expectEqual(ids[1], small.principal);
        try finishTurn(&queue, small);
        _ = try enqueue(&queue, ids[1], .control, 4, .other);
    }
    const large = queue.takeTurn().?;
    try testing.expectEqual(ids[0], large.principal);
    try testing.expectEqual(@as(u64, 17), large.jobs()[0].cost.payload);
    try testing.expectEqual(@as(u64, 9), queue.metrics().service_turns);
    try testing.expectEqual(@as(u64, 9), queue.metrics().max_head_wait_turns);
    try testing.expect(queue.metrics().max_head_wait_turns <= queue.headWaitBound());
    try finishTurn(&queue, large);
    try finishTurn(&queue, queue.takeTurn().?);
    try queue.deinit();
}

test "transaction queue holds all credits through stalls and isolates cleanup and control" {
    var memory = std.heap.ArenaAllocator.init(testing.allocator);
    defer memory.deinit();
    const ids = [_]PrincipalId{ @splat(1), @splat(2) };
    var queue = try Queue.init(memory.allocator(), &ids, .{
        .ordinary = .{ .requests = 4, .payload = 32, .storage = 20 },
        .bulk = .{
            .principal = .{ .requests = 2, .payload = 16, .storage = 12 },
            .global = .{ .requests = 3, .payload = 16, .storage = 12 },
            .max_payload = 32,
        },
    });

    const stalled = try queue.reserve(ids[0], .bulk, .{ .payload = 16, .storage = 12 });
    try testing.expect(queue.takeTurn() == null); // Header reserved, body outstanding.
    try queue.submit(stalled, .other, null);
    try testing.expectEqual(stalled, queue.takeTurn().?.jobs()[0].ticket);
    try testing.expectEqual(Usage{ .requests = 1, .payload = 16, .storage = 12 }, queue.classUsage(.bulk));
    try testing.expectError(error.InFlight, queue.cancel(stalled));
    try testing.expectError(error.Backpressure, queue.reserve(ids[0], .bulk, .{ .payload = 1, .storage = 0 }));
    try testing.expectError(error.Backpressure, queue.reserve(ids[0], .bulk, .{ .payload = 0, .storage = 1 }));
    try testing.expectError(error.GlobalCapacity, queue.reserve(ids[1], .bulk, .{ .payload = 1, .storage = 0 }));
    try testing.expectError(error.GlobalCapacity, queue.reserve(ids[1], .bulk, .{ .payload = 0, .storage = 1 }));
    const second = try queue.reserve(ids[0], .bulk, .{ .payload = 0, .storage = 0 });
    try testing.expectError(error.Backpressure, queue.reserve(ids[0], .bulk, .{ .payload = 0, .storage = 0 }));
    _ = try queue.cancel(second);

    const blocked = try enqueue(&queue, ids[0], .control, 1, .other);
    const unaffected = try enqueue(&queue, ids[1], .control, 1, .other);
    const cleanup = try queue.reserveCleanup(ids[0], .{ .payload = 0, .storage = 1 });
    try queue.submit(cleanup, .other, null);
    try testing.expectEqual(unaffected, queue.takeTurn().?.jobs()[0].ticket);
    try testing.expectEqual(cleanup, queue.takeTurn().?.jobs()[0].ticket);
    try testing.expect(queue.takeTurn() == null);
    try queue.finish(cleanup);
    try queue.finish(unaffected);
    try queue.finish(stalled);

    try testing.expectEqual(blocked, queue.takeTurn().?.jobs()[0].ticket);
    try queue.finish(blocked);
    try testing.expectEqual(Usage{}, queue.classUsage(.bulk));
    try testing.expectError(error.InvalidTicket, queue.finish(stalled));
    try queue.deinit();
}

test "transaction queue jumbo is exclusive and skips empty rounds without spinning" {
    var memory = std.heap.ArenaAllocator.init(testing.allocator);
    defer memory.deinit();
    const id: PrincipalId = @splat(1);
    var queue = try Queue.init(memory.allocator(), &.{id}, .{ .quantum = 1 });
    const large_cost: Cost = .{ .payload = max_message_payload, .storage = 0 };
    const small = try queue.reserve(id, .control, .{ .payload = 0, .storage = 0 });
    try testing.expectError(error.Backpressure, queue.reserve(id, .bulk, large_cost));
    _ = try queue.cancel(small);
    try testing.expectError(error.RequestTooLarge, queue.reserve(id, .bulk, .{ .payload = max_message_payload + 1, .storage = 0 }));
    const jumbo = try queue.reserve(id, .bulk, large_cost);
    try testing.expectError(error.Backpressure, queue.reserve(id, .control, .{ .payload = 0, .storage = 0 }));
    try queue.submit(jumbo, .other, null);
    const turn = queue.takeTurn().?;
    try testing.expectEqual(@as(usize, 1), turn.jobs().len);
    try testing.expectEqual(jumbo, turn.jobs()[0].ticket);
    try testing.expectEqual(@as(u64, max_message_payload), queue.metrics().service_turns);
    try queue.finish(jumbo);
    try queue.deinit();
}

test "transaction queue preserves order at append and payload turn boundaries" {
    var memory = std.heap.ArenaAllocator.init(testing.allocator);
    defer memory.deinit();
    const id: PrincipalId = @splat(1);
    var queue = try Queue.init(memory.allocator(), &.{id}, .{ .quantum = 4 });
    const first = try enqueue(&queue, id, .bulk, 3, .append);
    const second = try enqueue(&queue, id, .bulk, 2, .append);
    const read = try enqueue(&queue, id, .control, 1, .other);
    const third = try enqueue(&queue, id, .bulk, 1, .append);
    const expected = [_]Ticket{ first, second, read, third };
    for (expected) |ticket| {
        const turn = queue.takeTurn().?;
        try testing.expectEqual(@as(usize, 1), turn.jobs().len);
        try testing.expectEqual(ticket, turn.jobs()[0].ticket);
        try queue.finish(ticket);
    }
    try queue.deinit();
}

test "transaction queue packs a quantum even when individual payloads are smaller" {
    var memory = std.heap.ArenaAllocator.init(testing.allocator);
    defer memory.deinit();
    const id: PrincipalId = @splat(1);
    var limits: Limits = .{ .quantum = 6 };
    limits.bulk.max_payload = 2;
    limits.control.max_payload = 2;
    limits.cleanup.max_payload = 2;
    var queue = try Queue.init(memory.allocator(), &.{id}, limits);
    for (0..4) |_| _ = try enqueue(&queue, id, .bulk, 2, .append);
    const first = queue.takeTurn().?;
    try testing.expectEqual(3, first.jobs().len);
    for (first.jobs()) |job| try queue.finish(job.ticket);
    const last = queue.takeTurn().?;
    try testing.expectEqual(1, last.jobs().len);
    try queue.finish(last.jobs()[0].ticket);
    try queue.deinit();
}

test "transaction queue enrollment, ownership, cancellation and closed admission" {
    const ids = [_]PrincipalId{ @splat(1), @splat(2) };
    const fail_alloc = testing.failing_allocator;
    try testing.expectError(error.InvalidEnrollment, Queue.init(fail_alloc, &.{ ids[0], ids[0] }, .{}));
    try testing.expectError(error.InvalidEnrollment, Queue.init(fail_alloc, &.{}, .{}));
    try testing.expectError(error.InvalidLimits, Queue.init(fail_alloc, &ids, .{ .quantum = 0 }));
    var memory = std.heap.ArenaAllocator.init(testing.allocator);
    defer memory.deinit();
    var queue = try Queue.init(memory.allocator(), &ids, .{});
    var other = try Queue.init(memory.allocator(), &ids, .{});
    const empty: Cost = .{ .payload = 0, .storage = 0 };
    try testing.expectError(error.UnknownPrincipal, queue.reserve(@splat(3), .control, empty));
    try testing.expectError(error.IllegalClass, queue.reserve(ids[0], .cleanup, empty));

    const reserved = try queue.reserve(ids[0], .control, empty);
    try testing.expectError(error.Outstanding, queue.deinit());
    try testing.expectError(error.InvalidTicket, other.submit(reserved, .other, null));
    try testing.expectError(error.NotInFlight, queue.finish(reserved));
    _ = try queue.cancel(reserved);
    const fresh = try queue.reserve(ids[0], .control, empty);
    try testing.expectEqual(reserved.index, fresh.index);
    try testing.expectError(error.InvalidTicket, queue.finish(reserved));
    try queue.submit(fresh, .other, null);
    try testing.expectError(error.AlreadySubmitted, queue.submit(fresh, .other, null));

    queue.stop();
    try testing.expectError(error.Closed, queue.reserve(ids[0], .control, empty));
    const cleanup = try queue.reserveCleanup(ids[0], empty);
    try testing.expectError(error.IllegalClass, queue.submit(cleanup, .append, null));
    var marker: u8 = 0;
    try queue.submit(cleanup, .other, &marker);
    try testing.expectEqual(@as(?*anyopaque, &marker), try queue.cancel(cleanup));
    try testing.expectError(error.InvalidTicket, queue.cancel(cleanup));
    try finishTurn(&queue, queue.takeTurn().?);
    try queue.deinit();
    try other.deinit();
}

test "transaction queue rejects counter and storage overflow without consuming credit" {
    var memory = std.heap.ArenaAllocator.init(testing.allocator);
    defer memory.deinit();
    const ids = [_]PrincipalId{ @splat(1), @splat(2) };
    const max = std.math.maxInt(u64);
    var queue = try Queue.init(memory.allocator(), &ids, .{
        .ordinary = .{ .requests = 4, .payload = 32, .storage = max },
        .control = .{
            .principal = .{ .requests = 4, .payload = 32, .storage = max },
            .global = .{ .requests = 8, .payload = 64, .storage = max },
            .max_payload = 16,
        },
    });
    const full = try queue.reserve(ids[0], .control, .{ .payload = 0, .storage = max });
    const one: Cost = .{ .payload = 0, .storage = 1 };
    try testing.expectError(error.Backpressure, queue.reserve(ids[0], .control, one));
    try testing.expectError(error.GlobalCapacity, queue.reserve(ids[1], .control, one));
    try testing.expectEqual(Usage{ .requests = 1, .storage = max }, queue.classUsage(.control));
    _ = try queue.cancel(full);
    queue.serial = max - 1;
    const final = try queue.reserve(ids[0], .control, one);
    _ = try queue.cancel(final);
    try testing.expectError(error.TicketExhausted, queue.reserve(ids[1], .control, one));
    try testing.expectEqual(Usage{}, queue.classUsage(.control));
    try queue.deinit();
}

test "transaction queue pressure counts reservations, queued requests and in-flight work across classes" {
    const ids = [_]PrincipalId{ @splat(1), @splat(2) };
    var queue = try Queue.init(testing.allocator, &ids, .{});
    defer queue.deinit() catch unreachable;

    const control = try queue.reserve(ids[0], .control, .{ .payload = 2, .storage = 3 });
    const bulk = try queue.reserve(ids[0], .bulk, .{ .payload = 5, .storage = 7 });
    const cleanup = try queue.reserveCleanup(ids[1], .{ .payload = 11, .storage = 13 });
    try testing.expectEqual(Pressure{
        .control = .{ .requests = 1, .payload = 2, .storage = 3 },
        .bulk = .{ .requests = 1, .payload = 5, .storage = 7 },
        .cleanup = .{ .requests = 1, .payload = 11, .storage = 13 },
        .reserved = 3,
        .queued = 0,
        .in_flight = 0,
        .runnable_principals = 0,
        .max_current_head_wait_turns = 0,
        .head_wait_bound = queue.headWaitBound(),
        .metrics = .{},
        .closing = false,
    }, queue.pressure());

    try queue.submit(control, .append, null);
    try queue.submit(bulk, .append, null);
    const queued = queue.pressure();
    try testing.expectEqual(1, queued.reserved);
    try testing.expectEqual(2, queued.queued);
    try testing.expectEqual(1, queued.runnable_principals);

    const running = queue.takeTurn().?;
    try testing.expectEqual(2, running.count);
    try testing.expectError(error.InFlight, queue.cancel(control));
    const in_flight = queue.pressure();
    try testing.expectEqual(0, in_flight.queued);
    try testing.expectEqual(2, in_flight.in_flight);
    try testing.expectEqual(0, in_flight.runnable_principals);
    try testing.expectEqual(queued.control, in_flight.control);
    try testing.expectEqual(queued.bulk, in_flight.bulk);
    try queue.finish(bulk);
    try testing.expectEqual(1, queue.pressure().in_flight);
    try queue.finish(control);

    try testing.expectError(error.IllegalClass, queue.submit(cleanup, .append, null));
    try testing.expectEqual(1, queue.pressure().reserved);
    _ = try queue.cancel(cleanup);
    try testing.expectEqual(0, queue.pressure().reserved);
    try testing.expectError(error.InvalidTicket, queue.cancel(cleanup));
    queue.stop();
    const drain = try queue.reserveCleanup(ids[1], .{ .payload = 11, .storage = 13 });
    try queue.submit(drain, .other, null);
    const closing = queue.pressure();
    try testing.expect(closing.closing);
    try testing.expectEqual(1, closing.queued);
    try testing.expectEqual(1, closing.runnable_principals);
    _ = try queue.cancel(drain);
    const empty = queue.pressure();
    try testing.expectEqual(Usage{}, empty.control);
    try testing.expectEqual(Usage{}, empty.bulk);
    try testing.expectEqual(Usage{}, empty.cleanup);
    try testing.expectEqual(0, empty.queued);
}

test "transaction queue pressure observes virtual visits without changing eligibility or deficit" {
    const ids = [_]PrincipalId{ @splat(1), @splat(2) };
    var queue = try Queue.init(testing.allocator, &ids, .{ .quantum = 1 });
    defer queue.deinit() catch unreachable;
    const slow = try enqueue(&queue, ids[0], .bulk, 7, .other);
    _ = try enqueue(&queue, ids[1], .bulk, 3, .other);
    const before = queue.pressure();
    try testing.expectEqual(2, before.runnable_principals);
    try testing.expectEqual(Metrics{}, before.metrics);
    try testing.expectEqual(before, queue.pressure());

    const fast = queue.takeTurn().?;
    try testing.expectEqual(ids[1], fast.principal);
    const wait = queue.pressure();
    try testing.expectEqual(6, wait.metrics.service_turns);
    try testing.expectEqual(1, wait.metrics.granted_turns);
    try testing.expectEqual(1, wait.runnable_principals);
    try testing.expectEqual(6, wait.max_current_head_wait_turns);
    try testing.expectEqual(wait, queue.pressure());
    try testing.expect(wait.max_current_head_wait_turns <= wait.head_wait_bound);
    try finishTurn(&queue, fast);

    const blocked = try enqueue(&queue, ids[0], .bulk, 1, .other);
    const dispatched = queue.takeTurn().?;
    try testing.expectEqual(slow, dispatched.jobs()[0].ticket);
    const waiting = queue.pressure();
    try testing.expectEqual(10, waiting.metrics.service_turns);
    try testing.expectEqual(10, waiting.metrics.max_head_wait_turns);
    try testing.expectEqual(1, waiting.queued);
    try testing.expectEqual(0, waiting.runnable_principals);
    try testing.expectEqual(0, waiting.max_current_head_wait_turns);
    try finishTurn(&queue, dispatched);
    const ready = queue.pressure();
    try testing.expectEqual(1, ready.runnable_principals);
    try testing.expectEqual(0, ready.max_current_head_wait_turns);
    try testing.expectEqual(10, ready.metrics.max_head_wait_turns);
    _ = try queue.cancel(blocked);
}

test "transaction queue pressure resets the current head age only when that head leaves" {
    const ids = [_]PrincipalId{ @splat(1), @splat(2) };
    var queue = try Queue.init(testing.allocator, &ids, .{ .quantum = 1 });
    defer queue.deinit() catch unreachable;
    const head = try enqueue(&queue, ids[0], .bulk, 7, .other);
    const middle = try enqueue(&queue, ids[0], .control, 2, .other);
    const last = try enqueue(&queue, ids[0], .bulk, 1, .other);
    _ = try enqueue(&queue, ids[1], .bulk, 3, .other);
    try finishTurn(&queue, queue.takeTurn().?);
    try testing.expectEqual(6, queue.pressure().max_current_head_wait_turns);
    _ = try queue.cancel(middle);
    try testing.expectEqual(6, queue.pressure().max_current_head_wait_turns);
    try testing.expectEqual(2, queue.pressure().queued);
    _ = try queue.cancel(head);
    const replacement = queue.pressure();
    try testing.expectEqual(0, replacement.max_current_head_wait_turns);
    try testing.expectEqual(1, replacement.queued);
    try testing.expectEqual(1, replacement.runnable_principals);
    const run = queue.takeTurn().?;
    try testing.expectEqual(last, run.jobs()[0].ticket);
    try finishTurn(&queue, run);
}
