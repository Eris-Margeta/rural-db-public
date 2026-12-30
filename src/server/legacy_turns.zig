//! One synchronous RUR1 turn per ready client. The host holds the actor mutex
//! for all methods and owns the condition variable. Peers enqueue only after
//! receiving a complete request or transport refusal. Ticket order belongs
//! to the client ID. Running ownership belongs to one exact connection token.
//! A leader waiting on native storage can open a separate FIFO read turn.
const std = @import("std");
pub const Token = @import("legacy_registry.zig").Token;

pub const max_active = 128;
const Id = @FieldType(Token, "id");
const Entry = struct {
    token: Token,
    ticket: u64 = 0,
    ready: bool = false,
    read: bool = false,
};

pub const Turns = struct {
    entries: [max_active]?Entry = @splat(null),
    running: ?Token = null,
    reader: ?Token = null,
    read_window: bool = false,
    last_ticket: u64 = 0,
    last_attachment: u64 = 0,
    stopped: bool = false,

    /// Register the newest token after Registry.attach and before WELCOME.
    /// A displaced peer's waiting ticket becomes dormant until the new peer
    /// presents a complete request. It cannot block another ready client.
    pub fn attach(self: *Turns, token: Token) !void {
        if (self.stopped) return error.ServerStopping;
        if (token.generation <= self.last_attachment) return error.Replaced;
        if (self.find(token.id)) |entry| {
            entry.token = token;
            entry.ready = false;
        } else {
            for (&self.entries) |*slot| {
                if (slot.* != null) continue;
                slot.* = .{ .token = token };
                break;
            } else return error.TooManyClients;
        }
        self.last_attachment = token.generation;
    }

    pub fn enqueue(self: *Turns, token: Token) !void {
        try self.enqueueKind(token, false);
    }

    pub fn enqueueRead(self: *Turns, token: Token) !void {
        try self.enqueueKind(token, true);
    }

    fn enqueueKind(self: *Turns, token: Token, read: bool) !void {
        if (self.stopped) return error.ServerStopping;
        const entry = try self.current(token);
        if (entry.ready) return error.AlreadyQueued;
        if (self.running) |runner| {
            if (same(runner, token)) return error.AlreadyRunning;
        }
        if (self.reader) |runner| {
            if (same(runner, token)) return error.AlreadyRunning;
        }
        if (entry.ticket == 0) {
            self.last_ticket = std.math.add(u64, self.last_ticket, 1) catch return error.LimitExceeded;
            entry.ticket = self.last_ticket;
        }
        entry.read = read;
        entry.ready = true;
    }

    /// Return the oldest ready token even while another connection runs.
    /// A dormant ticket keeps its order without blocking ready peers.
    pub fn nextWaiting(self: *Turns) ?Token {
        return if (self.waitingHead(false)) |entry| entry.token else null;
    }

    /// The current leader may include the exact FIFO head in its work. The
    /// leader still owns finish; the host delivers the borrowed peer's result.
    pub fn borrow(self: *Turns, leader: Token, next: Token) !void {
        if (self.stopped) return error.ServerStopping;
        const runner = self.running orelse return error.NotRunning;
        if (!same(runner, leader)) return error.NotRunning;
        const entry = try self.current(next);
        if (self.waitingHead(false) != entry) return error.NotNext;
        entry.ticket = 0;
        entry.ready = false;
    }

    /// False leaves the ticket intact. Wait on the host's condition and try
    /// again after any turn or connection change. Only the exact ready peer
    /// at the head can acquire its own turn.
    pub fn take(self: *Turns, token: Token) !bool {
        if (self.stopped) return error.ServerStopping;
        const entry = try self.current(token);
        if (self.running != null or self.reader != null or self.waitingHead(false) != entry) return false;
        self.running = token;
        entry.ticket = 0;
        entry.ready = false;
        return true;
    }

    /// The acquiring peer alone releases its running turn, including after
    /// displacement. Stale cleanup must never release the successor's turn.
    pub fn finish(self: *Turns, token: Token) !void {
        const runner = self.running orelse return error.NotRunning;
        if (!same(runner, token)) return error.NotRunning;
        self.endReads();
        self.running = null;
    }

    /// Open the subordinate turn while the leader is waiting on storage.
    pub fn beginReads(self: *Turns) void {
        self.read_window = !self.stopped and self.running != null;
    }

    /// Close admission. The host waits on its condition until reading() is false.
    pub fn endReads(self: *Turns) void {
        self.read_window = false;
    }

    pub fn reading(self: *const Turns) bool {
        return self.reader != null;
    }

    /// Only the oldest ready reader can bypass queued writers. A replacement
    /// cannot process another request for the leader's client concurrently.
    pub fn takeRead(self: *Turns, token: Token) !bool {
        if (self.stopped) return error.ServerStopping;
        const entry = try self.current(token);
        if (!self.read_window or self.reader != null) return false;
        const runner = self.running orelse return false;
        if (self.waitingHead(true) != entry or std.mem.eql(u8, &runner.id, &token.id)) return false;
        self.reader = token;
        entry.ticket = 0;
        entry.ready = false;
        return true;
    }

    /// Ownership lasts until the exact acquiring token finishes, even after
    /// its slot was detached or transferred to another connection.
    pub fn finishRead(self: *Turns, token: Token) !void {
        const reader = self.reader orelse return error.NotRunning;
        if (!same(reader, token)) return error.NotRunning;
        self.reader = null;
    }

    /// Cancel only the exact current connection's pending work.
    pub fn cancel(self: *Turns, token: Token) void {
        const entry = self.current(token) catch return;
        entry.ticket = 0;
        entry.ready = false;
    }

    /// Displaced connections need no slot and may finish cleanup in any order.
    /// A peer holding either turn still owes its finish even after detach.
    pub fn detach(self: *Turns, token: Token) void {
        for (&self.entries) |*slot| {
            const entry = slot.* orelse continue;
            if (same(entry.token, token)) {
                slot.* = null;
                return;
            }
        }
    }

    /// Already running work may finish. The host wakes all waiting peers so
    /// they can return ServerStopping and release transport reservations.
    pub fn stop(self: *Turns) void {
        self.stopped = true;
        self.endReads();
    }

    fn waitingHead(self: *Turns, reads_only: bool) ?*Entry {
        if (self.stopped) return null;
        var first: ?*Entry = null;
        for (&self.entries) |*slot| {
            if (slot.*) |*entry| {
                if (!entry.ready or (reads_only and !entry.read)) continue;
                if (first == null or entry.ticket < first.?.ticket) first = entry;
            }
        }
        return first;
    }

    fn find(self: *Turns, id: Id) ?*Entry {
        for (&self.entries) |*slot| {
            if (slot.*) |*entry| {
                if (std.mem.eql(u8, &entry.token.id, &id)) return entry;
            }
        }
        return null;
    }

    fn current(self: *Turns, token: Token) !*Entry {
        const entry = self.find(token.id) orelse return error.Replaced;
        if (entry.token.generation != token.generation) return error.Replaced;
        return entry;
    }
};

fn same(a: Token, b: Token) bool {
    return a.generation == b.generation and std.mem.eql(u8, &a.id, &b.id);
}

const testing = std.testing;

fn peer(id: u8, generation: u64) Token {
    return .{ .id = @splat(id), .generation = generation };
}

test "transaction legacy turns 128 ready clients cannot be overtaken by a greedy reconnect" {
    var queue: Turns = .{};
    var tokens: [max_active]Token = undefined;
    for (&tokens, 1..) |*token, index| {
        token.* = peer(@intCast(index), index);
        try queue.attach(token.*);
        try queue.enqueue(token.*);
    }
    try testing.expectError(error.TooManyClients, queue.attach(peer(129, 129)));
    var greedy = tokens[0];
    try testing.expect(try queue.take(greedy));
    try queue.finish(greedy);
    for (tokens[1..], 129..) |token, generation| {
        const prior = greedy;
        greedy = peer(1, generation);
        try queue.attach(greedy);
        queue.cancel(prior);
        queue.detach(prior);
        try testing.expectError(error.Replaced, queue.take(prior));
        try testing.expect(!try queue.take(greedy));
        try queue.enqueue(greedy);
        try testing.expect(!try queue.take(greedy));
        try testing.expect(try queue.take(token));
        try queue.finish(token);
    }
    try testing.expect(try queue.take(greedy));
    try queue.finish(greedy);
    queue.detach(greedy);
    try queue.attach(peer(129, 256));
    try testing.expectError(error.Replaced, queue.attach(greedy));
}

test "transaction legacy turns replacement inherits only its waiting position after enqueue" {
    var queue: Turns = .{};
    const older = peer(1, 1);
    const original = peer(2, 2);
    const younger = peer(3, 3);
    const successor = peer(2, 4);
    for ([_]Token{ older, original, younger }) |token| {
        try queue.attach(token);
        try queue.enqueue(token);
    }
    try queue.attach(successor);
    try testing.expect(!try queue.take(successor));
    try testing.expectError(error.Replaced, queue.enqueue(original));
    try queue.enqueue(successor);
    try testing.expect(!try queue.take(successor));
    try testing.expect(try queue.take(older));
    try queue.finish(older);
    queue.detach(original);
    try testing.expect(!try queue.take(younger));
    try testing.expect(try queue.take(successor));
    try queue.finish(successor);
    try queue.enqueue(successor);
    try testing.expect(!try queue.take(successor));
    try testing.expect(try queue.take(younger));
    try queue.finish(younger);
    try testing.expect(try queue.take(successor));
    try queue.finish(successor);
}

test "transaction legacy turns dormant reconnects do not block and stale cleanup cannot release a turn" {
    var queue: Turns = .{};
    const original = peer(1, 1);
    const follower = peer(2, 2);
    const reconnect = peer(1, 3);
    const newer_follower = peer(2, 4);
    try queue.attach(original);
    try queue.enqueue(original);
    try queue.attach(follower);
    try queue.enqueue(follower);
    try queue.attach(reconnect);
    try testing.expect(try queue.take(follower));
    try queue.attach(newer_follower);
    try queue.enqueue(newer_follower);
    try queue.enqueue(reconnect);
    queue.detach(follower);
    try testing.expectError(error.NotRunning, queue.finish(newer_follower));
    try testing.expect(!try queue.take(reconnect));
    try queue.finish(follower);
    try testing.expect(try queue.take(reconnect));
    try testing.expectError(error.AlreadyRunning, queue.enqueue(reconnect));
    try testing.expectError(error.NotRunning, queue.finish(follower));
    queue.cancel(newer_follower);
    try queue.enqueue(newer_follower);
    queue.stop();
    try testing.expectError(error.ServerStopping, queue.take(newer_follower));
    try testing.expectError(error.ServerStopping, queue.attach(peer(3, 5)));
    try queue.finish(reconnect);
    queue.detach(reconnect);
    queue.detach(newer_follower);
}

test "transaction legacy turns borrow only the FIFO head and a borrowed peer rejoins at the tail" {
    var queue: Turns = .{};
    const leader = peer(1, 1);
    const last = peer(2, 2);
    const first = peer(3, 3);
    const second = peer(4, 4);
    for ([_]Token{ leader, last, first, second }) |token| try queue.attach(token);
    try testing.expectEqual(null, queue.nextWaiting());
    try queue.enqueue(leader);
    try queue.enqueue(first);
    try queue.enqueue(second);
    try queue.enqueue(last);
    try testing.expectEqual(leader, queue.nextWaiting().?);
    try testing.expectError(error.NotRunning, queue.borrow(leader, first));
    try testing.expect(try queue.take(leader));
    try testing.expectEqual(first, queue.nextWaiting().?);
    try testing.expectError(error.NotNext, queue.borrow(leader, second));
    try queue.borrow(leader, first);
    try testing.expectError(error.NotNext, queue.borrow(leader, first));
    try testing.expectError(error.NotRunning, queue.borrow(first, second));
    try testing.expectError(error.NotRunning, queue.finish(first));
    try queue.enqueue(first);
    try testing.expectEqual(second, queue.nextWaiting().?);
    try queue.borrow(leader, second);
    try testing.expectEqual(last, queue.nextWaiting().?);
    try testing.expect(!try queue.take(last));
    try queue.finish(leader);
    try testing.expect(try queue.take(last));
    try queue.finish(last);
    try testing.expect(try queue.take(first));
    try queue.finish(first);
    try testing.expectEqual(null, queue.nextWaiting());
}

test "transaction legacy turns borrow checks the exact displaced tokens" {
    var queue: Turns = .{};
    const leader = peer(1, 1);
    const waiting = peer(2, 2);
    const younger = peer(3, 3);
    const leader_replacement = peer(1, 4);
    const waiting_replacement = peer(2, 5);
    for ([_]Token{ leader, waiting, younger }) |token| {
        try queue.attach(token);
        try queue.enqueue(token);
    }
    try testing.expect(try queue.take(leader));
    try queue.attach(leader_replacement);
    try queue.enqueue(leader_replacement);
    try queue.attach(waiting_replacement);
    try testing.expectEqual(younger, queue.nextWaiting().?);
    try testing.expectError(error.Replaced, queue.borrow(leader, waiting));
    try testing.expectError(error.NotNext, queue.borrow(leader, waiting_replacement));
    try queue.enqueue(waiting_replacement);
    try testing.expectEqual(waiting_replacement, queue.nextWaiting().?);
    try testing.expectError(error.NotRunning, queue.borrow(leader_replacement, waiting_replacement));
    queue.detach(leader);
    try queue.borrow(leader, waiting_replacement);
    try testing.expectEqual(younger, queue.nextWaiting().?);
    try queue.finish(leader);
    try testing.expect(try queue.take(younger));
    try queue.finish(younger);
    try testing.expect(try queue.take(leader_replacement));
    try queue.finish(leader_replacement);
}

test "transaction legacy turns stop hides waiting work and allows the already running turn to finish" {
    var queue: Turns = .{};
    const leader = peer(1, 1);
    const waiting = peer(2, 2);
    for ([_]Token{ leader, waiting }) |token| {
        try queue.attach(token);
        try queue.enqueue(token);
    }
    try testing.expect(try queue.take(leader));
    try testing.expectEqual(waiting, queue.nextWaiting().?);
    queue.stop();
    try testing.expectEqual(null, queue.nextWaiting());
    try testing.expectError(error.ServerStopping, queue.borrow(leader, waiting));
    try testing.expectError(error.ServerStopping, queue.take(waiting));
    try queue.finish(leader);
}

test "transaction legacy turns a read window bypasses writers in read FIFO order" {
    var queue: Turns = .{};
    const leader = peer(1, 1);
    const writer = peer(2, 2);
    const first = peer(3, 3);
    const second = peer(4, 4);
    for ([_]Token{ leader, writer, first, second }) |token| try queue.attach(token);
    try queue.enqueue(leader);
    try queue.enqueue(writer);
    try queue.enqueueRead(first);
    try queue.enqueueRead(second);
    try testing.expect(!try queue.takeRead(first));
    try testing.expect(try queue.take(leader));
    try testing.expect(!try queue.takeRead(first));
    queue.beginReads();

    try testing.expect(!try queue.takeRead(writer));
    try testing.expect(!try queue.takeRead(second));
    try testing.expect(!try queue.take(first));
    try testing.expect(try queue.takeRead(first));
    try testing.expect(queue.reading());
    try testing.expectError(error.AlreadyRunning, queue.enqueue(first));
    try testing.expect(!try queue.takeRead(second));
    try testing.expectEqual(writer, queue.nextWaiting().?);
    try testing.expectError(error.NotRunning, queue.finish(first));
    try queue.finishRead(first);
    try testing.expect(!queue.reading());
    try testing.expect(try queue.takeRead(second));

    queue.endReads();
    try testing.expect(queue.reading());
    try queue.enqueueRead(first);
    try queue.finishRead(second);
    try testing.expect(!try queue.takeRead(first));
    try testing.expect(!try queue.take(writer));
    try queue.finish(leader);
    try testing.expect(try queue.take(writer));
    try queue.finish(writer);
    try testing.expect(try queue.take(first));
    try queue.finish(first);
}

test "transaction legacy turns a displaced reader remains responsible for drain" {
    var queue: Turns = .{};
    const leader = peer(1, 1);
    const original = peer(2, 2);
    const waiting = peer(3, 3);
    const replacement = peer(2, 4);
    for ([_]Token{ leader, original, waiting }) |token| try queue.attach(token);
    try queue.enqueue(leader);
    try queue.enqueueRead(original);
    try queue.enqueueRead(waiting);
    try testing.expect(try queue.take(leader));
    queue.beginReads();
    try testing.expect(try queue.takeRead(original));
    try queue.attach(replacement);
    try queue.enqueueRead(replacement);
    queue.cancel(original);
    queue.detach(original);
    try testing.expectError(error.Replaced, queue.takeRead(original));
    try testing.expectError(error.NotRunning, queue.finishRead(replacement));
    try testing.expect(!try queue.takeRead(waiting));

    queue.stop();
    queue.beginReads();
    try testing.expect(queue.reading());
    try testing.expectError(error.ServerStopping, queue.takeRead(waiting));
    try testing.expectError(error.ServerStopping, queue.take(waiting));
    try queue.finishRead(original);
    try testing.expect(!queue.reading());
    try testing.expectError(error.NotRunning, queue.finishRead(original));
    try queue.finish(leader);
}

test "transaction legacy turns closing a primary turn cannot strand or overlap a read" {
    var queue: Turns = .{};
    const leader = peer(1, 1);
    const reader = peer(2, 2);
    const replacement = peer(1, 3);
    const newest = peer(1, 4);
    for ([_]Token{ leader, reader }) |token| try queue.attach(token);
    try queue.enqueue(leader);
    try queue.enqueueRead(reader);
    try testing.expect(try queue.take(leader));
    queue.beginReads();
    try testing.expect(try queue.takeRead(reader));
    try queue.attach(replacement);
    try queue.enqueueRead(replacement);
    try testing.expect(!try queue.takeRead(replacement));
    try queue.finishRead(reader);
    try testing.expect(!try queue.takeRead(replacement));

    // The inherited waiting ticket gets the new request's classification.
    try queue.attach(newest);
    try queue.enqueue(newest);
    try queue.enqueueRead(reader);
    try testing.expectEqual(newest, queue.nextWaiting().?);
    try testing.expect(try queue.takeRead(reader));
    queue.detach(reader);
    try queue.finish(leader);
    try testing.expect(queue.reading());
    try testing.expect(!try queue.take(newest));
    try queue.finishRead(reader);
    try testing.expect(try queue.take(newest));
    try queue.finish(newest);
}
