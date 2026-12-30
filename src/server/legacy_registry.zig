//! RUR1 admission and acknowledgments. A managed registry delegates
//! durable state to the same recovery engine that records rows and swaps.
//! The owner holds the store lock, serializes calls, and authenticates a
//! connection before attaching its ID. The registry never owns a socket.
const std = @import("std");
const journal = @import("request_journal.zig");
const order = @import("legacy_order.zig");
const recovery = @import("request_recovery.zig");
const Id = journal.Id;
const max_online = 128;
const max_offline = 1024;
const capacity = max_online + max_offline;

pub const Token = struct { id: Id, generation: u64 };
pub const Attachment = struct { token: Token, replaced: ?Token, seen: u64, newest: u64 };
pub const Opened = struct {
    log: journal.Journal,
    registry: Registry,

    pub fn close(owner: *Opened) void {
        if (owner.registry.history) |history| {
            history.deinit();
            owner.log.a.destroy(history);
        }
        owner.log.close();
        owner.* = undefined;
    }
};

const Connection = struct {
    generation: u64,
    last_request: u64 = 0,
    last_answer: u64 = 0,
};

const Client = struct {
    id: Id,
    seen: u64 = 0,
    newest: u64 = 0,
    order: u64 = 0,
    recovered: bool = false,
    contested: ?u64 = null,
    connection: ?Connection = null,
};

pub const Registry = struct {
    clients: [capacity]Client = undefined,
    count: usize = 0,
    online: usize = 0,
    clock: u64 = 0,
    failed: bool = false,
    history: ?*recovery.State = null,
    compact_after: u64 = journal.compact_above,

    /// Full writer profile. Journal recovery and any uncertain dispositions
    /// must finish before the socket is published. Only the transport lives
    /// in this fixed table. All persisted floors have a single owner.
    pub fn openManaged(a: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, store_id: Id, life: Id, evidence: recovery.Evidence, tip: recovery.State.Tip) !Opened {
        var log = try journal.Journal.open(a, io, dir, store_id, life);
        errdefer log.close();
        const history = try a.create(recovery.State);
        errdefer a.destroy(history);
        history.* = try recovery.State.openWriter(a, &log, evidence, tip);
        errdefer history.deinit();
        const ids = try history.clientIds(a);
        defer a.free(ids);
        if (ids.len > capacity) return error.TooManyClients;
        var registry: Registry = .{ .history = history };
        for (ids) |id| {
            const floors = try history.floors(id);
            registry.clients[registry.count] = .{
                .id = id,
                .seen = floors.seen,
                .newest = floors.newest,
                .order = try registry.tick(),
                .recovered = true,
            };
            registry.count += 1;
        }
        const stale = try registry.restoreOrder(&log);
        const initial_count = registry.count;
        try registry.trimOffline(&log);
        // A forgotten ID may immediately enroll as a new incarnation.
        // Never allow it to inherit a stale position after a second crash.
        if (stale or registry.count != initial_count) try registry.saveOrder(&log);
        try registry.maintain(&log);
        return .{ .log = log, .registry = registry };
    }

    /// Called only between writer turns. If live history alone is over
    /// threshold, avoid rewriting that history on every request.
    pub fn maintain(self: *Registry, log: *journal.Journal) !void {
        const history = self.history orelse return;
        if (log.end <= self.compact_after) return;
        history.compact(log) catch return self.uncertain();
        self.compact_after = @max(journal.compact_above, log.end +| journal.compact_above / 4);
    }

    /// Use when taking custody of a journal: reject unsupported history
    /// before the normal journal opener can truncate or replace any file.
    /// A valid small-profile journal fits within the compaction threshold
    /// plus its final fixed-size line.
    pub fn openProtected(a: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, store_id: Id, life: Id) !Opened {
        var registry: Registry = .{};
        if (dir.statFile(io, journal.name, .{ .follow_symlinks = false })) |expected| {
            if (expected.kind != .file or expected.nlink != 1) return error.UnsafeJournal;
            if (expected.size > journal.compact_above + 61) return error.IncompatibleJournal;
            const file = try dir.openFile(io, journal.name, .{ .allow_directory = false, .follow_symlinks = false });
            defer file.close(io);
            const actual = try file.stat(io);
            if (actual.kind != .file or actual.nlink != 1 or actual.inode != expected.inode or actual.size != expected.size)
                return error.UnsafeJournal;
            var bytes: [journal.header_size]u8 = undefined;
            const count = try file.readPositionalAll(io, &bytes, 0);
            const header_id = try journal.decodeHeader(bytes[0..count]);
            if (!std.meta.eql(header_id, store_id)) return error.IncompatibleJournal;
            const probe: journal.Journal = .{ .a = a, .io = io, .dir = dir, .file = file, .store_id = store_id, .end = expected.size };
            try probe.scan(&registry, restore);
        } else |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        }
        var log = try journal.Journal.open(a, io, dir, store_id, life);
        errdefer log.close();
        try validateInput(&log);
        try registry.trimOffline(&log);
        return .{ .log = log, .registry = registry };
    }

    /// Attach to a journal that the owner already opened safely.
    pub fn open(log: *journal.Journal) !Registry {
        var registry: Registry = .{};
        try validateInput(log);
        try log.scan(&registry, restore);
        try registry.trimOffline(log);
        return registry;
    }

    fn validateInput(log: *const journal.Journal) !void {
        if (log.recovery.quarantined or log.recovery.truncated_bytes != 0) return error.IncompatibleJournal;
    }

    /// Before WELCOME, synchronously enroll a new ID and fence an older
    /// connection. The owner uses `replaced` to close the displaced socket.
    pub fn attach(self: *Registry, log: *journal.Journal, id: Id, resume_id: bool) !Attachment {
        try self.serving();
        const known = self.find(id);
        if (resume_id and known == null) return error.ClientForgotten;
        if (!resume_id and known != null) return error.ClientIdTaken;
        const previous = if (known) |index| self.clients[index].connection else null;
        if (previous == null and self.online == max_online) return error.TooManyClients;
        const generation = try self.tick();
        if (known == null) {
            if (self.count == capacity) try self.evict(log);
            try self.write(log, .{ .client = id });
            self.clients[self.count] = .{ .id = id };
            self.count += 1;
        }
        const c = &self.clients[known orelse (self.count - 1)];
        c.connection = .{ .generation = generation };
        c.order = generation;
        if (previous == null) self.online += 1;
        // A crash after WELCOME must age a returning peer with the other
        // active peers, never at its previous disconnected position.
        if (previous == null and known != null) try self.saveOrder(log);
        return .{
            .token = .{ .id = id, .generation = generation },
            .replaced = if (previous) |old| .{ .id = id, .generation = old.generation } else null,
            .seen = c.seen,
            .newest = c.newest,
        };
    }

    /// Check the live token immediately before taking work. A restored R/I
    /// client may establish its first contiguous acknowledgment even if the
    /// previous server died before persisting it. Subsequent acknowledgments
    /// are limited to the known answer prefix.
    pub fn admit(self: *Registry, log: *journal.Journal, token: Token, number: u64, seen: u64) !void {
        return self.admitTurn(log, token, number, seen, false);
    }

    /// The caller holds the writer turn until every staged acknowledgment
    /// is synced with the placements or explicitly flushed, even on refusal.
    pub fn admitAppend(self: *Registry, log: *journal.Journal, token: Token, number: u64, seen: u64) !void {
        return self.admitTurn(log, token, number, seen, true);
    }

    fn admitTurn(self: *Registry, log: *journal.Journal, token: Token, number: u64, seen: u64, stage: bool) !void {
        try self.serving();
        const index = self.current(token) orelse return error.Replaced;
        const c = &self.clients[index];
        const connection = &c.connection.?;
        if (c.contested) |serial| if (number != serial or seen >= serial) return error.NumberOutOfOrder;
        if (seen < c.seen or number <= seen) return error.NumberOutOfOrder;
        // The managed host advertises one outstanding request. Keep this
        // bound after HELLO as well: otherwise an active peer can withhold
        // Seen forever and retain unbounded non-compactable placements.
        if (self.history != null and number - seen != 1) return error.NumberOutOfOrder;
        if (connection.last_request == 0) {
            if (seen > c.newest and (!c.recovered or number - seen != 1)) return error.NumberOutOfOrder;
            if (number - 1 > @max(c.newest, seen)) return error.NumberOutOfOrder;
        } else {
            if (number <= connection.last_request or number - connection.last_request != 1 or seen > c.newest)
                return error.NumberOutOfOrder;
        }
        if (seen > c.seen) {
            if (self.history) |history| {
                if (c.recovered) {
                    history.resumeSeen(log, c.id, seen) catch return self.uncertain();
                } else if (stage) {
                    history.stageSeen(c.id, seen) catch return self.uncertain();
                } else {
                    history.advanceSeen(log, c.id, seen) catch return self.uncertain();
                }
            } else try self.write(log, .{ .seen = .{ .id = c.id, .number = seen } });
            c.seen = seen;
            c.newest = @max(c.newest, seen);
        }
        if (connection.last_request == 0) connection.last_answer = number - 1;
        connection.last_request = number;
        c.recovered = false;
    }

    /// Record a complete, emittable answer. A lost send remains retryable
    /// because only the client's acknowledged prefix advances `seen`.
    pub fn answered(self: *Registry, token: Token, number: u64) !void {
        try self.serving();
        const c = &self.clients[self.current(token) orelse return error.Replaced];
        const connection = &c.connection.?;
        if (number <= connection.last_answer or number > connection.last_request or number - connection.last_answer != 1)
            return error.NumberOutOfOrder;
        if (self.history) |history| try history.observeAnswer(token.id, number);
        connection.last_answer = number;
        if (c.contested == number) c.contested = null;
        c.newest = @max(c.newest, number);
    }

    /// A refusal for different bytes cannot acknowledge the original.
    /// Resume the same number on a fresh connection for the real result.
    pub fn contest(self: *Registry, token: Token, number: u64) !void {
        try self.serving();
        const c = &self.clients[self.current(token) orelse return error.Replaced];
        if (number != c.connection.?.last_request or number <= c.seen) return error.NumberOutOfOrder;
        c.contested = number;
    }

    pub fn detach(self: *Registry, log: *journal.Journal, token: Token, forget: bool) !void {
        const index = self.current(token) orelse return;
        const c = &self.clients[index];
        c.connection = null;
        self.online -= 1;
        c.order = self.tick() catch self.clock;
        if (forget) {
            try self.write(log, .{ .client_forgotten = c.id });
            self.remove(index);
        } else {
            try self.trimOffline(log);
            try self.saveOrder(log);
        }
    }

    /// Only the recovered journal can enroll an ID. The order record
    /// ranks disconnected clients, never grants or restores authority.
    fn restoreOrder(self: *Registry, log: *journal.Journal) !bool {
        if (log.recovery.quarantined or log.recovery.created) {
            // Stale data must never cross a journal replacement.
            if (log.dir.statFile(log.io, order.name, .{ .follow_symlinks = false })) |_| {
                try self.saveOrder(log);
            } else |err| if (err != error.FileNotFound) return err;
            return false;
        }
        const ids = try order.load(log.a, log.io, log.dir, log.store_id);
        defer log.a.free(ids);
        if (ids.len == 0) return false;
        // All remaining clients lost their connection at the crash, or
        // predate this optional record. Break ties in journal ID order.
        for (self.clients[0..self.count]) |*c| c.order += ids.len;
        self.clock += ids.len;
        var stale = false;
        for (ids, 1..) |id, rank| {
            if (self.find(id)) |i| self.clients[i].order = rank else stale = true;
        }
        return stale;
    }

    fn earlier(_: void, a: *const Client, b: *const Client) bool {
        return a.order < b.order;
    }

    fn saveOrder(self: *Registry, log: *journal.Journal) !void {
        if (self.history == null) return;
        var clients: [capacity]*const Client = undefined;
        var n: usize = 0;
        for (self.clients[0..self.count]) |*c| {
            if (c.connection != null) continue;
            clients[n] = c;
            n += 1;
        }
        std.mem.sort(*const Client, clients[0..n], {}, earlier);
        var ids: [capacity]Id = undefined;
        for (clients[0..n], 0..) |c, i| ids[i] = c.id;
        order.save(log.a, log.io, log.dir, log.store_id, ids[0..n]) catch return self.uncertain();
    }

    fn serving(self: *const Registry) !void {
        if (self.failed) return error.OutcomeUnknown;
    }

    fn find(self: *const Registry, id: Id) ?usize {
        for (self.clients[0..self.count], 0..) |c, index| {
            if (std.meta.eql(c.id, id)) return index;
        }
        return null;
    }

    fn current(self: *const Registry, token: Token) ?usize {
        const index = self.find(token.id) orelse return null;
        const connection = self.clients[index].connection orelse return null;
        return if (connection.generation == token.generation) index else null;
    }

    fn tick(self: *Registry) !u64 {
        self.clock = std.math.add(u64, self.clock, 1) catch return error.LimitExceeded;
        return self.clock;
    }

    fn remove(self: *Registry, index: usize) void {
        self.count -= 1;
        if (index != self.count) self.clients[index] = self.clients[self.count];
    }

    fn restore(self: *Registry, line: journal.Line) !void {
        switch (line) {
            .client => |id| {
                if (self.count == capacity or self.find(id) != null) return error.Corrupt;
                self.clients[self.count] = .{ .id = id, .order = try self.tick(), .recovered = true };
                self.count += 1;
            },
            .client_forgotten => |id| self.remove(self.find(id) orelse return error.Corrupt),
            .seen => |floor| {
                const c = &self.clients[self.find(floor.id) orelse return error.Corrupt];
                if (floor.number < c.seen) return error.Corrupt;
                c.seen = floor.number;
                c.newest = floor.number;
            },
            // Refuse even a resolved or subsequently retired K transaction.
            else => return error.IncompatibleJournal,
        }
    }

    fn trimOffline(self: *Registry, log: *journal.Journal) !void {
        while (self.count - self.online > max_offline) try self.evict(log);
    }

    fn evict(self: *Registry, log: *journal.Journal) !void {
        var oldest: ?usize = null;
        for (self.clients[0..self.count], 0..) |c, index| {
            if (c.connection == null and (oldest == null or c.order < self.clients[oldest.?].order)) oldest = index;
        }
        const index = oldest orelse return error.TooManyClients;
        try self.write(log, .{ .client_forgotten = self.clients[index].id });
        self.remove(index);
    }

    fn write(self: *Registry, log: *journal.Journal, line: journal.Line) !void {
        try self.serving();
        if (self.history) |history| {
            switch (line) {
                .client => |id| history.enroll(log, id) catch return self.uncertain(),
                .client_forgotten => |id| history.forget(log, id) catch return self.uncertain(),
                else => unreachable,
            }
            return self.maintain(log);
        }
        if (log.needsCompaction()) {
            const retained = try log.a.alloc(journal.Line, 2 * self.count);
            defer log.a.free(retained);
            var used: usize = 0;
            for (self.clients[0..self.count]) |c| {
                retained[used] = .{ .client = c.id };
                used += 1;
                if (c.seen == 0) continue;
                retained[used] = .{ .seen = .{ .id = c.id, .number = c.seen } };
                used += 1;
            }
            log.compact(retained[0..used]) catch return self.uncertain();
        }
        log.appendSynced(line) catch return self.uncertain();
    }

    fn uncertain(self: *Registry) error{OutcomeUnknown} {
        self.failed = true;
        return error.OutcomeUnknown;
    }
};

const e = std.testing;
const test_id: Id = @splat(1);
const test_store: Id = @splat(2);
const test_life: Id = @splat(3);

test "transaction legacy registry syncs enrollment and recovers first acknowledgment after restart" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    {
        var initial = try Registry.openProtected(e.allocator, e.io, tmp.dir, test_store, test_life);
        defer initial.log.close();
        const attached = try initial.registry.attach(&initial.log, test_id, false);
        try e.expectEqual(0, attached.seen);
        try e.expectEqual(0, attached.newest);
        try initial.registry.admit(&initial.log, attached.token, 1, 0);
        try initial.registry.answered(attached.token, 1);
        try e.expectError(error.NumberOutOfOrder, initial.registry.admit(&initial.log, attached.token, 3, 1));
    }
    {
        var reopened = try Registry.openProtected(e.allocator, e.io, tmp.dir, test_store, @splat(4));
        defer reopened.log.close();
        const attached = try reopened.registry.attach(&reopened.log, test_id, true);
        try e.expectEqual(0, attached.seen);
        try e.expectEqual(0, attached.newest);
        try e.expectError(error.NumberOutOfOrder, reopened.registry.admit(&reopened.log, attached.token, 3, 1));
        try reopened.registry.admit(&reopened.log, attached.token, 2, 1);
        try e.expectError(error.NumberOutOfOrder, reopened.registry.admit(&reopened.log, attached.token, 3, 2));
        try reopened.registry.answered(attached.token, 2);
        try reopened.registry.admit(&reopened.log, attached.token, 3, 2);
        try reopened.registry.answered(attached.token, 3);
    }
    var last = try Registry.openProtected(e.allocator, e.io, tmp.dir, test_store, @splat(5));
    defer last.log.close();
    const attached = try last.registry.attach(&last.log, test_id, true);
    try e.expectEqual(2, attached.seen);
    try e.expectEqual(2, attached.newest);
    try e.expectError(error.NumberOutOfOrder, last.registry.admit(&last.log, attached.token, 2, 1));
    try last.registry.admit(&last.log, attached.token, 3, 2);
}

test "transaction legacy registry replacement fences old work and keeps real welcome floors" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var owner = try Registry.openProtected(e.allocator, e.io, tmp.dir, test_store, test_life);
    defer owner.log.close();
    try e.expectError(error.ClientForgotten, owner.registry.attach(&owner.log, test_id, true));
    const initial = try owner.registry.attach(&owner.log, test_id, false);
    try e.expectError(error.ClientIdTaken, owner.registry.attach(&owner.log, test_id, false));
    try owner.registry.admit(&owner.log, initial.token, 1, 0);
    try owner.registry.answered(initial.token, 1);
    try owner.registry.admit(&owner.log, initial.token, 2, 1);
    try owner.registry.answered(initial.token, 2);

    const replaced = try owner.registry.attach(&owner.log, test_id, true);
    try e.expectEqual(initial.token, replaced.replaced.?);
    try e.expectEqual(1, replaced.seen);
    try e.expectEqual(2, replaced.newest);
    try e.expectError(error.Replaced, owner.registry.admit(&owner.log, initial.token, 3, 2));
    try e.expectError(error.Replaced, owner.registry.answered(initial.token, 2));
    try owner.registry.detach(&owner.log, initial.token, true);
    try owner.registry.admit(&owner.log, replaced.token, 2, 1);
    try owner.registry.answered(replaced.token, 2);
    try owner.registry.detach(&owner.log, replaced.token, true);
    try e.expectError(error.ClientForgotten, owner.registry.attach(&owner.log, test_id, true));
}

test "transaction legacy registry rejects retained class K lines before mutating their file" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var size: u64 = 0;
    {
        var log = try journal.Journal.open(e.allocator, e.io, tmp.dir, test_store, test_life);
        defer log.close();
        try log.appendBatchSynced(&.{
            .{ .client = test_id },
            .{ .swap_begins = .{ .id = test_id, .number = 1, .digest = @splat(1), .swaps = &.{.{ .key = "k", .expected = null, .new = null }} } },
            .{ .swap_done = .{ .id = test_id, .number = 1 } },
            .{ .seen = .{ .id = test_id, .number = 1 } },
            .{ .client_forgotten = test_id },
        });
        size = log.end;
        try e.expectError(error.IncompatibleJournal, Registry.open(&log));
    }
    try e.expectError(error.IncompatibleJournal, Registry.openProtected(e.allocator, e.io, tmp.dir, test_store, test_life));
    try e.expectEqual(size, (try tmp.dir.statFile(e.io, journal.name, .{})).size);
}

test "transaction legacy registry leaves a malformed journal tail intact" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var size: u64 = 0;
    {
        var log = try journal.Journal.open(e.allocator, e.io, tmp.dir, test_store, test_life);
        defer log.close();
        try log.appendSynced(.{ .client = test_id });
        try log.file.writePositionalAll(e.io, "torn", log.end);
        try log.file.sync(e.io);
        size = log.end + "torn".len;
    }
    try e.expectError(error.Malformed, Registry.openProtected(e.allocator, e.io, tmp.dir, test_store, test_life));
    try e.expectEqual(size, (try tmp.dir.statFile(e.io, journal.name, .{})).size);
}
const EnrollmentOnly = struct {
    fn receipt(_: *anyopaque, _: journal.Row) !recovery.RowEvidence {
        return error.UnexpectedRow;
    }
    fn swap(_: *anyopaque, _: journal.SwapBegins, _: []?journal.Hash) !recovery.Custody {
        return error.UnexpectedSwap;
    }
    fn verify(_: *anyopaque, _: journal.Row) !void {
        return error.UnexpectedRow;
    }

    fn open(context: *u8, dir: std.Io.Dir, life: u8) !Opened {
        return Registry.openManaged(e.allocator, e.io, dir, test_store, @splat(life), .{ .context = context, .receipt = receipt, .swapValues = swap }, .{ .context = context, .check = verify });
    }
};

test "transaction legacy registry ranks offline clients before crash-disconnected ones even after compaction" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var context: u8 = 0;
    const first: Id = @splat(88);
    const second: Id = @splat(77);
    const active: Id = @splat(1);
    {
        var owner = try EnrollmentOnly.open(&context, tmp.dir, 1);
        defer owner.close();
        const r = &owner.registry;
        const log = &owner.log;
        _ = try r.attach(log, active, false);
        const later = try r.attach(log, second, false);
        const earlier_id = try r.attach(log, first, false);
        try r.detach(log, earlier_id.token, false);
        try r.detach(log, later.token, false);
        try r.history.?.compact(log);
    }
    {
        var owner = try EnrollmentOnly.open(&context, tmp.dir, 2);
        defer owner.close();
        const r = &owner.registry;
        try e.expect(r.clients[r.find(first).?].order < r.clients[r.find(second).?].order);
        try e.expect(r.clients[r.find(second).?].order < r.clients[r.find(active).?].order);
        // A WELCOME followed immediately by a crash takes this ID out of
        // its old offline position even though no further frame arrived.
        _ = try r.attach(&owner.log, first, true);
    }
    {
        var owner = try EnrollmentOnly.open(&context, tmp.dir, 3);
        defer owner.close();
        const r = &owner.registry;
        try r.evict(&owner.log);
        try e.expectError(error.ClientForgotten, r.attach(&owner.log, second, true));
    }
    var owner = try EnrollmentOnly.open(&context, tmp.dir, 4);
    defer owner.close();
    try e.expectEqual(2, owner.registry.count);
    try e.expectError(error.ClientForgotten, owner.registry.attach(&owner.log, second, true));
    _ = try owner.registry.attach(&owner.log, first, true);
    _ = try owner.registry.attach(&owner.log, active, true);
}
test "transaction legacy registry an ID reused after a crash cannot inherit an old eviction ticket" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var context: u8 = 0;
    const stale: Id = @splat(1);
    const offline: Id = @splat(7);
    {
        var owner = try EnrollmentOnly.open(&context, tmp.dir, 1);
        defer owner.close();
        const r = &owner.registry;
        const log = &owner.log;
        const old = try r.attach(log, stale, false);
        const waiting = try r.attach(log, offline, false);
        try r.detach(log, old.token, false);
        try r.detach(log, waiting.token, false);
        // Die after the synced removal but before the order file changes.
        try r.evict(log);
    }
    {
        var owner = try EnrollmentOnly.open(&context, tmp.dir, 2);
        defer owner.close();
        _ = try owner.registry.attach(&owner.log, stale, false);
        // Now die with the new incarnation online.
    }
    var owner = try EnrollmentOnly.open(&context, tmp.dir, 3);
    defer owner.close();
    try owner.registry.evict(&owner.log);
    try e.expectError(error.ClientForgotten, owner.registry.attach(&owner.log, offline, true));
    _ = try owner.registry.attach(&owner.log, stale, true);
}

test "transaction legacy registry conflicting request bytes cannot retire the original answer" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var context: u8 = 0;
    var owner = try EnrollmentOnly.open(&context, tmp.dir, 1);
    defer owner.close();
    const r = &owner.registry;
    const log = &owner.log;
    const original = try r.attach(log, test_id, false);
    try r.admit(log, original.token, 1, 0);
    try r.answered(original.token, 1);
    const changed = try r.attach(log, test_id, true);
    try r.admit(log, changed.token, 1, 0);
    try r.contest(changed.token, 1);
    try e.expectError(error.NumberOutOfOrder, r.admitAppend(log, changed.token, 2, 1));
    const retry = try r.attach(log, test_id, true);
    try e.expectError(error.NumberOutOfOrder, r.admit(log, retry.token, 2, 1));
    try e.expectEqual(0, (try r.history.?.floors(test_id)).seen);
    try r.admit(log, retry.token, 1, 0);
    try r.answered(retry.token, 1);
    try r.admit(log, retry.token, 2, 1);
    try e.expectEqual(1, (try r.history.?.floors(test_id)).seen);
}

test "transaction legacy registry enforces the advertised pending limit on later requests" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    var context: u8 = 0;
    var owner = try EnrollmentOnly.open(&context, tmp.dir, 1);
    defer owner.close();
    const r = &owner.registry;
    const log = &owner.log;
    const token = (try r.attach(log, test_id, false)).token;
    try r.admit(log, token, 1, 0);
    try r.answered(token, 1);
    try e.expectError(error.NumberOutOfOrder, r.admitAppend(log, token, 2, 0));
    try e.expectError(error.NumberOutOfOrder, r.admit(log, token, 2, 0));
    try r.admit(log, token, 2, 1);
    try r.answered(token, 2);
}
