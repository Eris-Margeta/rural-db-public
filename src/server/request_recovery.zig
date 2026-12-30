//! Legacy RU-05 journal reconciliation (§§6–7). The owner serializes all
//! operations with log/CAS access and calls recover before admitting work.
//! The journal has positions and request digests, not original request bytes
//! or proof that an unrelated process never wrote between server lives.
const std = @import("std");
const journal = @import("request_journal.zig");
const receipt_log = @import("../storage/receipt_log.zig");
const Allocator = std.mem.Allocator;
const Id = journal.Id;
const Line = journal.Line;
const Number = journal.Number;
const Hash = journal.Hash;
const Digest = journal.Digest;

pub const Custody = enum { continuous, foreign, unknown };

/// The host authenticates the committed receipt for the exact node/sequence.
/// A null receipt means no such committed row. The bytes are the complete
/// original engine receipt, owned by the host and valid for the caller's use.
pub const RowEvidence = struct {
    custody: Custody,
    receipt: ?struct { hash: Hash, bytes: []const u8 } = null,
};

pub const Evidence = struct {
    context: *anyopaque,
    receipt: *const fn (*anyopaque, journal.Row) anyerror!RowEvidence,
    /// Fill all values from one stable committed cut, in the supplied swap
    /// order. Return continuous only if intervening engine access, rollback
    /// and reuse by another writer have been ruled out. The current lock alone
    /// cannot establish that fact. Inaccessible values may be reported unknown.
    swapValues: *const fn (*anyopaque, journal.SwapBegins, []?Hash) anyerror!Custody,
};

pub const Resolution = enum { pending, committed, struck_out, in_doubt };
pub const Action = struct { request: Number, resolution: Resolution, line: ?Line };
pub const Replay = union(enum) {
    fresh,
    retry,
    waiting,
    row_receipt: []const u8,
    swap_done,
    in_doubt,
};

const Position = struct {
    node: [32]u8,
    sequence: u64,

    fn of(row: journal.Row) Position {
        var key: Position = .{ .node = @splat(0), .sequence = row.sequence };
        @memcpy(key.node[0..row.node.len], row.node);
        return key;
    }
};

const Entry = struct {
    input: union(enum) { row: journal.Row, swap: journal.SwapBegins },
    resolution: Resolution = .pending,

    fn digest(entry: Entry) Digest {
        return switch (entry.input) {
            inline else => |input| input.digest,
        };
    }

    fn own(a: Allocator, line: Line) !Entry {
        switch (line) {
            .row => |data| {
                var row = data;
                row.node = try a.dupe(u8, row.node);
                return .{ .input = .{ .row = row } };
            },
            .swap_begins => |data| {
                const swaps = try a.alloc(journal.Swap, data.swaps.len);
                errdefer a.free(swaps);
                var copied: usize = 0;
                errdefer for (swaps[0..copied]) |swap| a.free(swap.key);
                for (data.swaps, swaps) |src, *dst| {
                    dst.* = src;
                    dst.key = try a.dupe(u8, src.key);
                    copied += 1;
                }
                var swap = data;
                swap.swaps = swaps;
                return .{ .input = .{ .swap = swap } };
            },
            else => unreachable,
        }
    }

    fn deinit(entry: Entry, a: Allocator) void {
        switch (entry.input) {
            .row => |row| a.free(row.node),
            .swap => |swap| {
                for (swap.swaps) |op| a.free(op.key);
                a.free(swap.swaps);
            },
        }
    }
};

const Client = struct {
    seen: u64 = 0,
    newest: u64 = 0,
    answered: u64 = 0,
    requests: std.AutoArrayHashMapUnmanaged(u64, Entry) = .empty,
};

pub const State = struct {
    // At most one authenticated acknowledgment per active peer. These
    // floors remain invisible until their placement batch is durable.
    staged: [128]Number = undefined,
    staged_count: usize = 0,
    a: Allocator,
    clients: std.AutoHashMapUnmanaged(Id, Client) = .empty,
    placed: std.AutoHashMapUnmanaged(Position, void) = .empty,
    open_swap: ?Number = null,
    ready: bool = false,
    failed: bool = false,
    tip: ?Tip = null,

    /// The live exclusive writer establishes the first vacant position of
    /// each node before placing a group. An independent journal reader keeps
    /// all doubtful positions reserved.
    pub const Tip = struct {
        context: *anyopaque,
        check: *const fn (*anyopaque, journal.Row) anyerror!void,
    };
    pub fn load(a: Allocator, log: *const journal.Journal) !State {
        var result: State = .{ .a = a };
        errdefer result.deinit();
        try log.scan(&result, ingest);
        return result;
    }

    pub fn open(a: Allocator, log: *journal.Journal, host: Evidence) !State {
        var result = try load(a, log);
        errdefer result.deinit();
        try result.recover(log, host);
        return result;
    }

    pub fn openWriter(a: Allocator, log: *journal.Journal, host: Evidence, tip: Tip) !State {
        var result: State = .{ .a = a, .tip = tip };
        errdefer result.deinit();
        try log.scan(&result, ingest);
        try result.recover(log, host);
        return result;
    }

    pub fn deinit(s: *State) void {
        var clients = s.clients.valueIterator();
        while (clients.next()) |client| {
            for (client.requests.values()) |entry| entry.deinit(s.a);
            client.requests.deinit(s.a);
        }
        s.clients.deinit(s.a);
        s.placed.deinit(s.a);
        s.* = undefined;
    }

    /// Plan without modifying memory or the journal. Both matching positions
    /// and equal CAS images need custody evidence. A valid row with the wrong
    /// hash proves absence only if the host can rule out rollback/replacement.
    /// The caller owns the returned actions and frees them with `s.a`.
    pub fn planRecovery(s: *State, host: Evidence) ![]Action {
        if (s.failed) return error.OutcomeUnknown;
        var actions: std.ArrayList(Action) = .empty;
        defer actions.deinit(s.a);
        var clients = s.clients.iterator();
        while (clients.next()) |kv| {
            const client = kv.value_ptr;
            for (client.requests.keys(), client.requests.values()) |serial, entry| {
                if (entry.resolution != .pending) continue;
                const number: Number = .{ .id = kv.key_ptr.*, .number = serial };
                const resolution = switch (entry.input) {
                    .row => |row| try checkRow(host, row),
                    .swap => |swap| try checkSwap(host, swap),
                };
                const line: ?Line = switch (resolution) {
                    .committed => if (entry.input == .swap) .{ .swap_done = number } else null,
                    .struck_out => .{ .struck_out = number },
                    .in_doubt => .{ .in_doubt = number },
                    .pending => unreachable,
                };
                try actions.append(s.a, .{ .request = number, .resolution = resolution, .line = line });
            }
        }
        return actions.toOwnedSlice(s.a);
    }

    /// Persist all strike-outs and ambiguous/terminal swap decisions before
    /// any new positions can be offered. This is what permits a struck-out
    /// position to be reused, even by a request with identical engine bytes.
    pub fn recover(s: *State, log: *journal.Journal, host: Evidence) !void {
        if (s.ready) return error.AlreadyRecovered;
        const actions = try s.planRecovery(host);
        defer s.a.free(actions);
        var writes: std.ArrayList(Line) = .empty;
        defer writes.deinit(s.a);
        for (actions) |action| if (action.line) |line| try writes.append(s.a, line);
        log.appendBatchSynced(writes.items) catch |err| {
            s.failed = true;
            return err;
        };
        for (actions) |action| s.setResolution(action.request, action.resolution);
        s.ready = true;
    }

    fn serving(s: *const State) !void {
        if (s.failed) return error.OutcomeUnknown;
        if (!s.ready) return error.RecoveryRequired;
    }

    /// The connection enforces its own strictly incrementing frame numbers.
    /// A journal gap can stand for a read or a failed CAS with no disk line.
    /// Retained digest mismatches always reject, including after strike-out.
    pub fn replay(s: *const State, id: Id, number: u64, operation: u16, bytes: []const u8, host: Evidence) !Replay {
        try s.serving();
        const client = s.clients.get(id) orelse return error.ClientForgotten;
        if (number <= client.seen) return error.NumberOutOfOrder;
        const entry = client.requests.get(number) orelse return .fresh;
        if (!std.mem.eql(u8, &entry.digest(), &journal.requestDigest(operation, bytes))) return error.RequestReused;
        return switch (entry.resolution) {
            .pending => .waiting,
            .struck_out => .retry,
            .in_doubt => .in_doubt,
            .committed => switch (entry.input) {
                .swap => .swap_done,
                .row => |row| row: {
                    const witness = try host.receipt(host.context, row);
                    if (witness.custody != .continuous) return error.ReceiptUnavailable;
                    const receipt = witness.receipt orelse return error.ReceiptUnavailable;
                    if (!std.mem.eql(u8, &receipt.hash, &row.hash)) return error.ReceiptUnavailable;
                    break :row .{ .row_receipt = receipt.bytes };
                },
            },
        };
    }

    pub const Floors = struct { seen: u64, newest: u64 };

    /// When a transport cannot validate the supplied bytes, it cannot
    /// answer on behalf of any retained operation, even a struck-out one.
    pub fn retains(s: *const State, id: Id, number: u64) bool {
        const client = s.clients.get(id) orelse return false;
        return client.requests.contains(number);
    }

    pub fn floors(s: *const State, id: Id) !Floors {
        try s.serving();
        const client = s.clients.get(id) orelse return error.ClientForgotten;
        return .{ .seen = client.seen, .newest = client.newest };
    }

    /// Record every emitted answer, including operations that have no journal
    /// line. Older replayed answers can be emitted again without adding a gap.
    pub fn observeAnswer(s: *State, id: Id, number: u64) !void {
        try s.serving();
        const client = s.clients.getPtr(id) orelse return error.ClientForgotten;
        if (number == 0) return error.NumberOutOfOrder;
        if (number <= client.answered) return;
        if (number - client.answered != 1) return error.NumberOutOfOrder;
        // A placed append or begun swap cannot be answered before its terminal
        // decision. Earlier no-line operations still count toward the prefix.
        if (client.requests.get(number)) |entry| if (entry.resolution == .pending) return error.RequestPending;
        client.answered = number;
        client.newest = @max(client.newest, number);
    }

    /// An acknowledgment drops a contiguous prefix only after the floor sync.
    pub fn advanceSeen(s: *State, log: *journal.Journal, id: Id, seen: u64) !void {
        try s.serving();
        const client = s.clients.getPtr(id) orelse return error.ClientForgotten;
        if (seen < client.seen or seen > client.answered) return error.NumberOutOfOrder;
        try s.persistSeen(log, id, client, seen);
    }

    /// Only for an exclusive fresh append round. The owner calls flushSeen
    /// before releasing the turn, including rounds of only refusals. Until
    /// then no previous result is retired and no answer may be emitted.
    pub fn stageSeen(s: *State, id: Id, seen: u64) !void {
        try s.serving();
        const client = s.clients.getPtr(id) orelse return error.ClientForgotten;
        if (seen < client.seen or seen > client.answered) return error.NumberOutOfOrder;
        if (seen == client.seen) return;
        if (s.open_swap != null or s.staged_count == s.staged.len) return error.RequestPending;
        for (s.staged[0..s.staged_count]) |item| {
            if (std.meta.eql(id, item.id)) return error.RequestPending;
        }
        s.staged[s.staged_count] = .{ .id = id, .number = seen };
        s.staged_count += 1;
    }

    pub fn flushSeen(s: *State, log: *journal.Journal) !void {
        try s.serving();
        if (s.staged_count != 0) try s.persistGroup(log, &.{});
    }

    fn persistGroup(s: *State, log: *journal.Journal, rows: []const Line) !void {
        errdefer s.failed = true;
        if (s.staged_count == 0) return log.appendBatchSynced(rows);
        const batch = try s.a.alloc(Line, s.staged_count + rows.len);
        defer s.a.free(batch);
        const acks = s.staged[0..s.staged_count];
        for (acks, 0..) |item, i| batch[i] = .{ .seen = item };
        @memcpy(batch[acks.len..], rows);
        try log.appendBatchSynced(batch);
        for (acks) |item| s.dropThrough(s.clients.getPtr(item.id).?, item.number);
        s.staged_count = 0;
    }

    /// Use only on the first authenticated frame of a restored client. The
    /// caller checks that the frame number is seen + 1 and scopes this power
    /// to the first admission; later acknowledgments use advanceSeen.
    pub fn resumeSeen(s: *State, log: *journal.Journal, id: Id, seen: u64) !void {
        try s.serving();
        const client = s.clients.getPtr(id) orelse return error.ClientForgotten;
        if (seen < client.seen) return error.NumberOutOfOrder;
        for (client.requests.keys(), client.requests.values()) |serial, entry| {
            if (serial <= seen and entry.resolution == .pending) return error.RequestPending;
        }
        try s.persistSeen(log, id, client, seen);
    }

    fn persistSeen(s: *State, log: *journal.Journal, id: Id, client: *Client, seen: u64) !void {
        if (seen == client.seen) return;
        try s.writeSync(log, .{ .seen = .{ .id = id, .number = seen } });
        s.dropThrough(client, seen);
    }

    fn idLessThan(_: void, left: Id, right: Id) bool {
        return std.mem.lessThan(u8, &left, &right);
    }

    /// Owned list of currently enrolled IDs, in byte order.
    pub fn clientIds(s: *State, a: Allocator) ![]Id {
        try s.serving();
        const ids = try a.alloc(Id, s.clients.count());
        var iter = s.clients.keyIterator();
        for (ids) |*id| id.* = iter.next().?.*;
        std.mem.sort(Id, ids, {}, idLessThan);
        return ids;
    }

    const Retained = struct {
        number: Number,
        entry: *const Entry,

        fn releasedRow(record: Retained) bool {
            return record.entry.input == .row and
                (record.entry.resolution == .struck_out or record.entry.resolution == .in_doubt);
        }

        fn lessThan(_: void, left: Retained, right: Retained) bool {
            // A live row can occupy any position vacated by a strike-out.
            // Replay all vacated placements before any such live owner.
            if (left.releasedRow() != right.releasedRow()) return left.releasedRow();
            return switch (std.mem.order(u8, &left.number.id, &right.number.id)) {
                .lt => true,
                .gt => false,
                .eq => left.number.number < right.number.number,
            };
        }

        fn append(record: Retained, a: Allocator, lines: *std.ArrayList(Line)) !void {
            try lines.append(a, switch (record.entry.input) {
                .row => |row| .{ .row = row },
                .swap => |swap| .{ .swap_begins = swap },
            });
            const terminal: Line = switch (record.entry.resolution) {
                // A committed row keeps its placement and is verified against
                // the engine again on reopen, just as in the original log.
                .committed => if (record.entry.input == .swap) .{ .swap_done = record.number } else return,
                .struck_out => .{ .struck_out = record.number },
                .in_doubt => .{ .in_doubt = record.number },
                .pending => return error.RequestPending,
            };
            try lines.append(a, terminal);
        }
    };

    /// Publish only a complete replacement journal from a quiescent state.
    /// Acknowledged prefixes survive independently of volatile R/I answers.
    pub fn compact(s: *State, log: *journal.Journal) !void {
        try s.serving();
        if (s.open_swap != null or s.hasPendingRows()) return error.RequestPending;
        const ids = try s.clientIds(s.a);
        defer s.a.free(ids);
        var lines: std.ArrayList(Line) = .empty;
        defer lines.deinit(s.a);
        var retained: std.ArrayList(Retained) = .empty;
        defer retained.deinit(s.a);
        for (ids) |id| {
            const client = s.clients.getPtr(id).?;
            try lines.append(s.a, .{ .client = id });
            if (client.seen != 0) try lines.append(s.a, .{ .seen = .{ .id = id, .number = client.seen } });
            for (client.requests.keys(), client.requests.values()) |serial, *entry| {
                try retained.append(s.a, .{ .number = .{ .id = id, .number = serial }, .entry = entry });
            }
        }
        std.mem.sort(Retained, retained.items, {}, Retained.lessThan);
        for (retained.items) |record| try record.append(s.a, &lines);
        errdefer s.failed = true;
        try log.compact(lines.items);
    }

    /// Register and sync before WELCOME. Sessions and offline eviction are
    /// owned by the surrounding legacy server.
    pub fn enroll(s: *State, log: *journal.Journal, id: Id) !void {
        try s.serving();
        if (s.clients.contains(id)) return error.ClientIdTaken;
        try s.clients.ensureUnusedCapacity(s.a, 1);
        try s.writeSync(log, .{ .client = id });
        s.clients.putAssumeCapacityNoClobber(id, .{});
    }

    pub fn forget(s: *State, log: *journal.Journal, id: Id) !void {
        try s.serving();
        if (!s.clients.contains(id)) return error.ClientForgotten;
        if (s.open_swap) |open_request| if (std.meta.eql(id, open_request.id)) return error.RequestPending;
        const client = s.clients.getPtr(id).?;
        for (client.requests.values()) |entry| if (entry.resolution == .pending) return error.RequestPending;
        try s.writeSync(log, .{ .client_forgotten = id });
        s.removeClient(id);
    }

    /// Write group placements and sync before passing the first row to the
    /// engine. The scheduler accounts for the bytes of the actual engine rows.
    pub fn placeRows(s: *State, log: *journal.Journal, lines: []const Line) !void {
        try s.serving();
        if (lines.len > 2048 or (s.tip != null and lines.len == 0)) return error.GroupTooLarge;
        if (s.open_swap != null or s.hasPendingRows()) return error.RequestPending;
        try s.preflightRows(lines);
        errdefer s.failed = true;
        for (lines) |line| try s.ingest(line);
        try s.persistGroup(log, lines);
    }

    fn preflightRows(s: *State, lines: []const Line) !void {
        var serials: std.AutoHashMapUnmanaged(Number, void) = .empty;
        defer serials.deinit(s.a);
        var positions: std.AutoHashMapUnmanaged(Position, void) = .empty;
        defer positions.deinit(s.a);
        var node_tips: std.AutoHashMapUnmanaged([32]u8, u64) = .empty;
        defer node_tips.deinit(s.a);

        for (lines) |line| {
            if (line != .row) return error.Malformed;
            _ = try journal.encodedSize(line);
            const row = line.row;
            for (s.staged[0..s.staged_count]) |item| {
                if (std.meta.eql(item.id, row.id) and item.number >= row.number) return error.NumberOutOfOrder;
            }
            const request: Number = .{ .id = row.id, .number = row.number };
            const position = Position.of(row);
            if (lines.len > 1) {
                if ((try serials.getOrPut(s.a, request)).found_existing) return error.RequestReused;
                if ((try positions.getOrPut(s.a, position)).found_existing) return error.AmbiguousPlacement;
            }
            if (s.tip) |tip| {
                if (lines.len == 1) {
                    try tip.check(tip.context, row);
                } else {
                    const latest = try node_tips.getOrPut(s.a, position.node);
                    if (latest.found_existing) {
                        if (row.sequence - 1 != latest.value_ptr.*) return error.PlaceDiffers;
                    } else try tip.check(tip.context, row);
                    latest.value_ptr.* = row.sequence;
                }
            }
            _ = try s.checkStart(true, request, row.digest);
            if (s.placed.contains(position)) return error.AmbiguousPlacement;
        }
    }

    /// Call after the engine's group wait. Every pending row must be visible
    /// at its recorded committed position before any success is admitted.
    pub fn confirmRows(s: *State, host: Evidence) !void {
        try s.serving();
        if (s.open_swap != null) return error.RequestPending;
        errdefer s.failed = true;
        const actions = try s.planRecovery(host);
        defer s.a.free(actions);
        for (actions) |action| if (action.resolution != .committed) return error.PlaceDiffers;
        for (actions) |action| s.setResolution(action.request, .committed);
    }

    /// The owner performs the engine pre-read, then calls this before CAS.
    pub fn beginSwap(s: *State, log: *journal.Journal, swap: journal.SwapBegins) !void {
        try s.serving();
        if (s.open_swap != null or s.hasPendingRows()) return error.RequestPending;
        const line: Line = .{ .swap_begins = swap };
        _ = try journal.encodedSize(line);
        errdefer s.failed = true;
        try s.ingest(line);
        try log.appendSynced(line);
    }

    /// A known result is appended before any next swap. Code 12 retains the
    /// open record and ends admission. A later sync covers a written result.
    pub fn finishSwap(s: *State, log: *journal.Journal, request: Number, engine_code: u32) !void {
        try s.serving();
        if (s.open_swap == null or !std.meta.eql(s.open_swap.?, request)) return error.RequestPending;
        if (engine_code > 12) return error.Malformed;
        errdefer s.failed = true;
        if (engine_code == 12) return error.OutcomeUnknown;
        const line: Line = if (engine_code == 0) .{ .swap_done = request } else .{ .struck_out = request };
        try log.append(line);
        s.setResolution(request, if (engine_code == 0) .committed else .struck_out);
    }

    fn hasPendingRows(s: *State) bool {
        var clients = s.clients.valueIterator();
        while (clients.next()) |client| {
            for (client.requests.values()) |entry| if (entry.input == .row and entry.resolution == .pending) return true;
        }
        return false;
    }

    fn writeSync(s: *State, log: *journal.Journal, line: Line) !void {
        errdefer s.failed = true;
        try log.appendSynced(line);
    }

    fn ingest(s: *State, line: Line) !void {
        switch (line) {
            .client => |id| {
                if (s.clients.contains(id)) return error.Corrupt;
                try s.clients.putNoClobber(s.a, id, .{});
            },
            .client_forgotten => |id| {
                if (!s.clients.contains(id)) return error.Corrupt;
                if (s.open_swap) |request| if (std.meta.eql(request.id, id)) return error.Corrupt;
                s.removeClient(id);
            },
            .row => |row| try s.start(line, .{ .id = row.id, .number = row.number }, row.digest),
            .swap_begins => |swap| try s.start(line, .{ .id = swap.id, .number = swap.number }, swap.digest),
            .swap_done, .struck_out, .in_doubt => |request| {
                const client = s.clients.getPtr(request.id) orelse return error.Corrupt;
                const entry = client.requests.getPtr(request.number) orelse return error.Corrupt;
                if (entry.resolution != .pending or (line == .swap_done and entry.input != .swap)) return error.Corrupt;
                s.setResolution(request, switch (line) {
                    .swap_done => .committed,
                    .struck_out => .struck_out,
                    .in_doubt => .in_doubt,
                    else => unreachable,
                });
            },
            .seen => |request| {
                const client = s.clients.getPtr(request.id) orelse return error.Corrupt;
                if (request.number < client.seen) return error.Corrupt;
                if (s.open_swap) |swap| if (std.meta.eql(swap.id, request.id) and swap.number <= request.number) return error.Corrupt;
                s.dropThrough(client, request.number);
            },
        }
    }

    fn checkStart(s: *State, row: bool, request: Number, digest: Digest) !*Client {
        if (s.open_swap != null) return error.Corrupt;
        const client = s.clients.getPtr(request.id) orelse return error.Corrupt;
        if (request.number <= client.seen) return error.Corrupt;
        if (client.requests.get(request.number)) |entry| {
            if (!std.mem.eql(u8, &entry.digest(), &digest)) return error.RequestReused;
            if (entry.resolution != .struck_out or (entry.input == .row) != row) return error.Corrupt;
        }
        return client;
    }

    fn start(s: *State, line: Line, request: Number, digest: Digest) !void {
        const client = try s.checkStart(line == .row, request, digest);
        const entry = try Entry.own(s.a, line);
        errdefer entry.deinit(s.a);
        if (entry.input == .row) {
            const position = Position.of(entry.input.row);
            if (s.placed.contains(position)) return error.AmbiguousPlacement;
            try s.placed.putNoClobber(s.a, position, {});
            errdefer _ = s.placed.remove(position);
            try s.install(client, request.number, entry);
        } else {
            try s.install(client, request.number, entry);
            s.open_swap = request;
        }
    }

    fn install(s: *State, client: *Client, serial: u64, entry: Entry) !void {
        if (try client.requests.fetchPut(s.a, serial, entry)) |old| old.value.deinit(s.a);
        client.newest = @max(client.newest, serial);
    }

    fn setResolution(s: *State, request: Number, resolution: Resolution) void {
        const client = s.clients.getPtr(request.id).?;
        const entry = client.requests.getPtr(request.number).?;
        if (entry.input == .row and !s.reserves(resolution)) _ = s.placed.remove(Position.of(entry.input.row));
        if (entry.input == .swap) s.open_swap = null;
        entry.resolution = resolution;
    }

    fn dropThrough(s: *State, client: *Client, seen: u64) void {
        var index = client.requests.count();
        while (index != 0) {
            index -= 1;
            if (client.requests.keys()[index] > seen) continue;
            const entry = client.requests.values()[index];
            client.requests.swapRemoveAt(index);
            s.freeEntry(entry);
        }
        client.seen = seen;
        client.newest = @max(client.newest, seen);
        client.answered = @max(client.answered, seen);
    }

    fn removeClient(s: *State, id: Id) void {
        var client = s.clients.fetchRemove(id).?.value;
        for (client.requests.values()) |entry| s.freeEntry(entry);
        client.requests.deinit(s.a);
    }

    fn reserves(s: *const State, resolution: Resolution) bool {
        // A terminal in-doubt result can never be promoted or re-applied.
        // Only a writer with a mandatory live tip check may independently
        // fill a vacancy. A late acknowledgment must not erase its claim.
        return resolution != .struck_out and !(s.tip != null and resolution == .in_doubt);
    }

    fn freeEntry(s: *State, entry: Entry) void {
        if (entry.input == .row and s.reserves(entry.resolution)) _ = s.placed.remove(Position.of(entry.input.row));
        entry.deinit(s.a);
    }
};

fn checkRow(host: Evidence, row: journal.Row) !Resolution {
    const witness = try host.receipt(host.context, row);
    if (witness.custody != .continuous) return .in_doubt;
    const receipt = witness.receipt orelse return .struck_out;
    return if (std.mem.eql(u8, &receipt.hash, &row.hash)) .committed else .struck_out;
}

fn checkSwap(host: Evidence, swap: journal.SwapBegins) !Resolution {
    var values: [journal.max_swaps]?Hash = undefined;
    const actual = values[0..swap.swaps.len];
    if (try host.swapValues(host.context, swap, actual) != .continuous) return .in_doubt;
    var all_old = true;
    var all_new = true;
    for (swap.swaps, actual) |op, value| {
        all_old = all_old and std.meta.eql(op.expected, value);
        all_new = all_new and std.meta.eql(op.new, value);
    }
    if (all_old) return .struck_out;
    // Any duplicate key means this CAS could not have installed the new image.
    // Do not infer success from values that may happen to match its arguments.
    if (all_new) {
        for (swap.swaps, 0..) |op, index| {
            receipt_log.validateKey(op.key) catch return .in_doubt;
            if (!std.unicode.utf8ValidateSlice(op.key)) return .in_doubt;
            for (swap.swaps[0..index]) |prior| if (std.mem.eql(u8, op.key, prior.key)) return .in_doubt;
        }
        return .committed;
    }
    return .in_doubt;
}

const testing = std.testing;
const test_allocator = testing.allocator;
const io = testing.io;
const store_id: Id = @splat(1);
const life: Id = @splat(2);
const alice: Id = @splat(3);
const bob: Id = @splat(4);
const h1: Hash = .{ 0x12, 0x20 } ++ @as(Digest, @splat(5));
const h2: Hash = .{ 0x1e, 0x20 } ++ @as(Digest, @splat(6));
const append_op = 0x0030;
const swap_op = 0x0041;
const request_bytes = "canonical operation bytes";
const exact_receipt = "authenticated original engine receipt bytes";

fn rowLine(id: Id, number: u64, sequence: u64) Line {
    return .{ .row = .{ .id = id, .number = number, .digest = journal.requestDigest(append_op, request_bytes), .node = "atlas", .sequence = sequence, .hash = h1 } };
}

const Engine = struct {
    custody: Custody = .continuous,
    row_hash: ?Hash = null,
    values: []const ?Hash = &.{},

    fn receipt(context: *anyopaque, placed: journal.Row) anyerror!RowEvidence {
        const self: *Engine = @ptrCast(@alignCast(context));
        try testing.expectEqualStrings("atlas", placed.node);
        return .{ .custody = self.custody, .receipt = if (self.row_hash) |hash| .{ .hash = hash, .bytes = exact_receipt } else null };
    }

    fn swapValues(context: *anyopaque, pending: journal.SwapBegins, result: []?Hash) anyerror!Custody {
        const self: *Engine = @ptrCast(@alignCast(context));
        try testing.expectEqual(pending.swaps.len, result.len);
        try testing.expectEqual(result.len, self.values.len);
        @memcpy(result, self.values);
        return self.custody;
    }

    fn evidence(engine: *Engine) Evidence {
        return .{ .context = engine, .receipt = receipt, .swapValues = swapValues };
    }
};

test "transaction reconciliation strikes before reuse and returns only the current owner's receipt" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const alice_row = rowLine(alice, 1, 1);
    const bob_row = rowLine(bob, 1, 1);
    var engine: Engine = .{};
    const host = engine.evidence();
    {
        var log = try journal.Journal.open(test_allocator, io, tmp.dir, store_id, life);
        defer log.close();
        try log.appendBatchSynced(&.{ .{ .client = alice }, .{ .client = bob }, alice_row });
        var state = try State.load(test_allocator, &log);
        defer state.deinit();
        try testing.expectError(error.RecoveryRequired, state.replay(alice, 1, append_op, request_bytes, host));
        const before = log.end;
        const plan = try state.planRecovery(host);
        defer test_allocator.free(plan);
        try testing.expectEqual(1, plan.len);
        try testing.expectEqual(Resolution.struck_out, plan[0].resolution);
        try testing.expectEqual(alice, plan[0].line.?.struck_out.id);
        try testing.expectEqual(before, log.end);
        try state.recover(&log, host);
        try testing.expect(log.end > before);
        try testing.expectEqual(Replay.retry, try state.replay(alice, 1, append_op, request_bytes, host));

        try state.placeRows(&log, &.{bob_row});
        try testing.expectEqual(Replay.waiting, try state.replay(bob, 1, append_op, request_bytes, host));
        try testing.expectError(error.RequestPending, state.observeAnswer(bob, 1));
        try testing.expectError(error.RequestPending, state.placeRows(&log, &.{rowLine(alice, 2, 2)}));
        engine.row_hash = h1;
        try state.confirmRows(host);
        try testing.expectEqualStrings(exact_receipt, (try state.replay(bob, 1, append_op, request_bytes, host)).row_receipt);
        try testing.expectEqual(Replay.retry, try state.replay(alice, 1, append_op, request_bytes, host));
        try testing.expectError(error.RequestReused, state.replay(alice, 1, append_op, "other bytes", host));
        try testing.expectError(error.RequestReused, state.replay(bob, 1, append_op + 1, request_bytes, host));
    }

    var log = try journal.Journal.open(test_allocator, io, tmp.dir, store_id, life);
    defer log.close();
    var state = try State.open(test_allocator, &log, host);
    defer state.deinit();
    try testing.expectEqual(Replay.retry, try state.replay(alice, 1, append_op, request_bytes, host));
    try testing.expectEqualStrings(exact_receipt, (try state.replay(bob, 1, append_op, request_bytes, host)).row_receipt);
    engine.row_hash = h2;
    try testing.expectError(error.ReceiptUnavailable, state.replay(bob, 1, append_op, request_bytes, host));
}

test "transaction reconciliation refuses overlapping or foreign row evidence" {
    var engine: Engine = .{ .custody = .foreign, .row_hash = h1 };
    const host = engine.evidence();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var log = try journal.Journal.open(test_allocator, io, tmp.dir, store_id, life);
    defer log.close();
    const first = rowLine(alice, 1, 1);
    try log.appendBatchSynced(&.{ .{ .client = alice }, .{ .client = bob }, first });
    {
        var state = try State.open(test_allocator, &log, host);
        defer state.deinit();
        try testing.expectEqual(Replay.in_doubt, try state.replay(alice, 1, append_op, request_bytes, host));
    }
    engine.custody = .continuous;
    {
        // A later matching observation cannot promote test_allocator durable doubt marker.
        var state = try State.open(test_allocator, &log, host);
        defer state.deinit();
        try testing.expectEqual(Replay.in_doubt, try state.replay(alice, 1, append_op, request_bytes, host));
    }
    try log.appendSynced(rowLine(bob, 1, 1));
    try testing.expectError(error.AmbiguousPlacement, State.open(test_allocator, &log, host));
}

const swap_inputs = [_]journal.Swap{ .{ .key = "one", .expected = h1, .new = h2 }, .{ .key = "two", .expected = null, .new = h1 } };

fn swapBegin(id: Id, serial: u64, swaps: []const journal.Swap) journal.SwapBegins {
    return .{ .id = id, .number = serial, .digest = journal.requestDigest(swap_op, request_bytes), .swaps = swaps };
}

test "transaction reconciliation classifies old, new, no-op, mixed and foreign swaps" {
    const cases = [_]struct { values: []const ?Hash, custody: Custody = .continuous, swaps: []const journal.Swap = &swap_inputs, resolution: Resolution }{
        .{ .values = &.{ h1, null }, .resolution = .struck_out },
        .{ .values = &.{ h2, h1 }, .resolution = .committed },
        .{ .values = &.{ h1, h1 }, .resolution = .in_doubt },
        .{ .values = &.{ h2, h1 }, .custody = .foreign, .resolution = .in_doubt },
        .{ .values = &.{ h1, null }, .custody = .unknown, .resolution = .in_doubt },
        .{ .values = &.{h1}, .swaps = &.{.{ .key = "x", .expected = h1, .new = h1 }}, .resolution = .struck_out },
        .{ .values = &.{ h2, h2 }, .swaps = &.{ swap_inputs[0], swap_inputs[0] }, .resolution = .in_doubt },
    };
    for (cases) |item| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var log = try journal.Journal.open(test_allocator, io, tmp.dir, store_id, life);
        defer log.close();
        try log.appendBatchSynced(&.{ .{ .client = alice }, .{ .swap_begins = swapBegin(alice, 1, item.swaps) } });
        var engine: Engine = .{ .custody = item.custody, .values = item.values };
        const host = engine.evidence();
        const expected: Replay = switch (item.resolution) {
            .committed => .swap_done,
            .struck_out => .retry,
            .in_doubt => .in_doubt,
            .pending => unreachable,
        };
        {
            var state = try State.load(test_allocator, &log);
            defer state.deinit();
            const plan = try state.planRecovery(host);
            defer test_allocator.free(plan);
            try testing.expectEqual(1, plan.len);
            try testing.expectEqual(item.resolution, plan[0].resolution);
            try state.recover(&log, host);
            try testing.expectEqual(expected, try state.replay(alice, 1, swap_op, request_bytes, host));
            try testing.expectError(error.RequestReused, state.replay(alice, 1, swap_op, "altered", host));
        }
        // Once the resolution is logged it does not depend on later key values.
        var state = try State.open(test_allocator, &log, host);
        defer state.deinit();
        try testing.expectEqual(expected, try state.replay(alice, 1, swap_op, request_bytes, host));
    }
}

test "transaction reconciliation advances contiguous seen and preserves an unknown CAS for reopen" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var log = try journal.Journal.open(test_allocator, io, tmp.dir, store_id, life);
    defer log.close();
    var engine: Engine = .{ .values = &.{ h2, h1 } };
    const host = engine.evidence();
    {
        var state = try State.open(test_allocator, &log, host);
        defer state.deinit();
        try state.enroll(&log, alice);
        try state.enroll(&log, bob);
        try testing.expectError(error.NumberOutOfOrder, state.advanceSeen(&log, alice, 1));
        try testing.expectError(error.NumberOutOfOrder, state.observeAnswer(alice, 2));
        try state.observeAnswer(alice, 1); // No journal line for this read.
        try state.advanceSeen(&log, alice, 1);
        const pending = swapBegin(alice, 2, &swap_inputs);
        try state.beginSwap(&log, pending);
        try testing.expectEqual(Replay.waiting, try state.replay(alice, 2, swap_op, request_bytes, host));
        try testing.expectError(error.RequestPending, state.observeAnswer(alice, 2));
        try testing.expectError(error.RequestPending, state.placeRows(&log, &.{rowLine(bob, 1, 1)}));
        try testing.expectError(error.OutcomeUnknown, state.finishSwap(&log, .{ .id = alice, .number = 2 }, 12));
        try testing.expectError(error.OutcomeUnknown, state.replay(alice, 2, swap_op, request_bytes, host));
    }
    {
        var state = try State.open(test_allocator, &log, host);
        defer state.deinit();
        try testing.expectEqual(State.Floors{ .seen = 1, .newest = 2 }, try state.floors(alice));
        try testing.expectError(error.NumberOutOfOrder, state.replay(alice, 1, swap_op, request_bytes, host));
        try testing.expectEqual(Replay.swap_done, try state.replay(alice, 2, swap_op, request_bytes, host));
        try state.observeAnswer(alice, 2);
        try state.advanceSeen(&log, alice, 2);
        try state.forget(&log, bob);
    }
    var state = try State.open(test_allocator, &log, host);
    defer state.deinit();
    try testing.expectEqual(State.Floors{ .seen = 2, .newest = 2 }, try state.floors(alice));
    try testing.expectError(error.ClientForgotten, state.floors(bob));
    try testing.expectError(error.NumberOutOfOrder, state.replay(alice, 2, swap_op, request_bytes, host));
}

test "transaction legacy state restores a first acknowledgment without skipping pending K records" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine: Engine = .{ .row_hash = h1 };
    const host = engine.evidence();
    {
        var log = try journal.Journal.open(test_allocator, io, tmp.dir, store_id, life);
        defer log.close();
        var state = try State.open(test_allocator, &log, host);
        defer state.deinit();
        try state.enroll(&log, alice);
        try state.observeAnswer(alice, 1);
        try state.observeAnswer(alice, 2);
    }
    {
        var log = try journal.Journal.open(test_allocator, io, tmp.dir, store_id, life);
        defer log.close();
        var state = try State.open(test_allocator, &log, host);
        defer state.deinit();
        try testing.expectEqual(State.Floors{ .seen = 0, .newest = 0 }, try state.floors(alice));
        try testing.expectError(error.NumberOutOfOrder, state.advanceSeen(&log, alice, 2));
        try testing.expectError(error.ClientForgotten, state.resumeSeen(&log, bob, 2));
        try state.placeRows(&log, &.{rowLine(alice, 3, 1)});
        const before = log.end;
        try testing.expectError(error.RequestPending, state.resumeSeen(&log, alice, 3));
        try testing.expectError(error.RequestPending, state.compact(&log));
        try testing.expectEqual(before, log.end);
        try testing.expectEqual(Replay.waiting, try state.replay(alice, 3, append_op, request_bytes, host));

        try state.resumeSeen(&log, alice, 2);
        try testing.expectError(error.NumberOutOfOrder, state.resumeSeen(&log, alice, 1));
        try testing.expectError(error.NumberOutOfOrder, state.advanceSeen(&log, alice, 3));
        try state.confirmRows(host);
        try state.observeAnswer(alice, 3);
        try state.advanceSeen(&log, alice, 3);
    }
    var log = try journal.Journal.open(test_allocator, io, tmp.dir, store_id, life);
    defer log.close();
    var state = try State.open(test_allocator, &log, host);
    defer state.deinit();
    try testing.expectEqual(State.Floors{ .seen = 3, .newest = 3 }, try state.floors(alice));
    try testing.expectError(error.NumberOutOfOrder, state.replay(alice, 3, append_op, request_bytes, host));
}

test "transaction legacy state compact preserves reused placements, terminal swaps and client floors" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const departed: Id = @splat(11);
    var engine: Engine = .{ .row_hash = h1 };
    const host = engine.evidence();
    {
        var log = try journal.Journal.open(test_allocator, io, tmp.dir, store_id, life);
        defer log.close();
        try log.appendBatchSynced(&.{
            .{ .client = bob },
            .{ .client = alice },
            .{ .client = departed },
            .{ .client_forgotten = departed },
            .{ .seen = .{ .id = bob, .number = 1 } },
            rowLine(bob, 2, 1),
            .{ .struck_out = .{ .id = bob, .number = 2 } },
            rowLine(alice, 1, 1),
            rowLine(bob, 3, 2),
            .{ .in_doubt = .{ .id = bob, .number = 3 } },
            .{ .swap_begins = swapBegin(alice, 2, &swap_inputs) },
            .{ .swap_done = .{ .id = alice, .number = 2 } },
            .{ .swap_begins = swapBegin(bob, 4, &swap_inputs) },
            .{ .struck_out = .{ .id = bob, .number = 4 } },
            .{ .swap_begins = swapBegin(alice, 3, &swap_inputs) },
            .{ .in_doubt = .{ .id = alice, .number = 3 } },
        });
        var state = try State.open(test_allocator, &log, host);
        defer state.deinit();
        try expectCompactedState(&state, host);
        const before = log.end;
        try state.compact(&log);
        try testing.expect(log.end < before);
        try expectCompactedState(&state, host);
        const compacted = log.end;
        try state.compact(&log);
        try testing.expectEqual(compacted, log.end);
    }
    var log = try journal.Journal.open(test_allocator, io, tmp.dir, store_id, life);
    defer log.close();
    var state = try State.open(test_allocator, &log, host);
    defer state.deinit();
    try expectCompactedState(&state, host);
    try testing.expectError(error.ClientForgotten, state.floors(departed));
    try testing.expectError(error.AmbiguousPlacement, state.placeRows(&log, &.{rowLine(alice, 4, 2)}));
}

fn expectCompactedState(state: *State, host: Evidence) !void {
    const ids = try state.clientIds(test_allocator);
    defer test_allocator.free(ids);
    try testing.expectEqualSlices(Id, &.{ alice, bob }, ids);
    try testing.expectEqual(State.Floors{ .seen = 0, .newest = 3 }, try state.floors(alice));
    try testing.expectEqual(State.Floors{ .seen = 1, .newest = 4 }, try state.floors(bob));
    try testing.expectEqualStrings(exact_receipt, (try state.replay(alice, 1, append_op, request_bytes, host)).row_receipt);
    try testing.expectEqual(Replay.swap_done, try state.replay(alice, 2, swap_op, request_bytes, host));
    try testing.expectEqual(Replay.in_doubt, try state.replay(alice, 3, swap_op, request_bytes, host));
    try testing.expectError(error.NumberOutOfOrder, state.replay(bob, 1, append_op, request_bytes, host));
    try testing.expectEqual(Replay.retry, try state.replay(bob, 2, append_op, request_bytes, host));
    try testing.expectEqual(Replay.in_doubt, try state.replay(bob, 3, append_op, request_bytes, host));
    try testing.expectEqual(Replay.retry, try state.replay(bob, 4, swap_op, request_bytes, host));
    try testing.expectError(error.RequestReused, state.replay(bob, 2, append_op, "other bytes", host));
}

const GroupEngine = struct {
    durable: [2]u64 = @splat(0),
    tip_calls: [2]usize = @splat(0),

    fn nodeIndex(name: []const u8) !usize {
        if (std.mem.eql(u8, name, "atlas")) return 0;
        if (std.mem.eql(u8, name, "harbor")) return 1;
        return error.TestUnexpectedNode;
    }

    fn checkTip(context: *anyopaque, row: journal.Row) anyerror!void {
        const self: *GroupEngine = @ptrCast(@alignCast(context));
        const index = try nodeIndex(row.node);
        self.tip_calls[index] += 1;
        if (row.sequence - 1 != self.durable[index]) return error.PlaceDiffers;
    }

    fn receipt(context: *anyopaque, row: journal.Row) anyerror!RowEvidence {
        const self: *GroupEngine = @ptrCast(@alignCast(context));
        const index = try nodeIndex(row.node);
        return .{ .custody = .continuous, .receipt = if (row.sequence <= self.durable[index])
            .{ .hash = if (index == 0) h1 else h2, .bytes = exact_receipt }
        else
            null };
    }

    fn swapValues(_: *anyopaque, _: journal.SwapBegins, _: []?Hash) anyerror!Custody {
        return error.TestUnexpectedSwap;
    }

    fn evidence(self: *GroupEngine) Evidence {
        return .{ .context = self, .receipt = receipt, .swapValues = swapValues };
    }

    fn tip(self: *GroupEngine) State.Tip {
        return .{ .context = self, .check = checkTip };
    }
};

fn harborLine(id: Id, number: u64, sequence: u64) Line {
    var line = rowLine(id, number, sequence);
    line.row.node = "harbor";
    line.row.hash = h2;
    return line;
}

test "transaction legacy state manages interleaved rows with one tip check per node" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var log = try journal.Journal.open(test_allocator, io, tmp.dir, store_id, life);
    defer log.close();
    var engine: GroupEngine = .{ .durable = .{ 7, 13 } };
    const host = engine.evidence();
    var state = try State.openWriter(test_allocator, &log, host, engine.tip());
    defer state.deinit();
    try state.enroll(&log, alice);
    try state.enroll(&log, bob);
    const group = [_]Line{ rowLine(alice, 1, 8), harborLine(bob, 1, 14), rowLine(alice, 2, 9), harborLine(bob, 2, 15) };
    try state.placeRows(&log, &group);
    try testing.expectEqual([_]usize{ 1, 1 }, engine.tip_calls);
    for (group) |line| {
        try testing.expectEqual(Replay.waiting, try state.replay(line.row.id, line.row.number, append_op, request_bytes, host));
    }
    engine.durable = .{ 9, 15 };
    try state.confirmRows(host);
    for (group) |line| {
        try testing.expectEqualStrings(exact_receipt, (try state.replay(line.row.id, line.row.number, append_op, request_bytes, host)).row_receipt);
    }
}

test "transaction legacy state rejects wrong tips, gaps and group duplicates before taking any place" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var log = try journal.Journal.open(test_allocator, io, tmp.dir, store_id, life);
    defer log.close();
    var engine: GroupEngine = .{};
    const host = engine.evidence();
    var state = try State.openWriter(test_allocator, &log, host, engine.tip());
    defer state.deinit();
    try state.enroll(&log, alice);
    try state.enroll(&log, bob);
    const before = log.end;
    const first = rowLine(alice, 1, 1);
    try testing.expectError(error.PlaceDiffers, state.placeRows(&log, &.{ first, harborLine(bob, 1, 2) }));
    try testing.expectError(error.PlaceDiffers, state.placeRows(&log, &.{ first, harborLine(bob, 1, 1), rowLine(alice, 2, 3) }));
    try testing.expectError(error.AmbiguousPlacement, state.placeRows(&log, &.{ first, harborLine(bob, 1, 1), rowLine(alice, 2, 2), rowLine(bob, 2, 1) }));
    try testing.expectError(error.RequestReused, state.placeRows(&log, &.{ first, harborLine(alice, 1, 1) }));
    try testing.expectEqual(before, log.end);
    try testing.expectEqual(0, state.placed.count());
    try testing.expectEqual(State.Floors{ .seen = 0, .newest = 0 }, try state.floors(alice));
    try testing.expectEqual(State.Floors{ .seen = 0, .newest = 0 }, try state.floors(bob));
    try testing.expectEqual(Replay.fresh, try state.replay(alice, 1, append_op, request_bytes, host));
    try testing.expectEqual(Replay.fresh, try state.replay(bob, 1, append_op, request_bytes, host));
    try state.placeRows(&log, &.{ first, harborLine(bob, 1, 1) });
    try testing.expectEqual(2, state.placed.count());
}

test "transaction legacy state reopens and compacts a group with only its durable prefixes" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var engine: GroupEngine = .{};
    const host = engine.evidence();
    {
        var log = try journal.Journal.open(test_allocator, io, tmp.dir, store_id, life);
        defer log.close();
        try log.appendBatchSynced(&.{
            .{ .client = alice },
            .{ .client = bob },
            rowLine(alice, 1, 1),
            .{ .in_doubt = .{ .id = alice, .number = 1 } },
        });
        var state = try State.openWriter(test_allocator, &log, host, engine.tip());
        defer state.deinit();
        try state.placeRows(&log, &.{ rowLine(bob, 1, 1), harborLine(alice, 2, 1), rowLine(bob, 2, 2), harborLine(alice, 3, 2) });
        try testing.expectEqual(Replay.in_doubt, try state.replay(alice, 1, append_op, request_bytes, host));
        try testing.expectEqual(Replay.waiting, try state.replay(bob, 2, append_op, request_bytes, host));
        try testing.expectError(error.RequestPending, state.compact(&log));
        // Both node prefixes landed, but the process never confirmed the group.
        engine.durable = .{ 1, 1 };
    }
    {
        var log = try journal.Journal.open(test_allocator, io, tmp.dir, store_id, life);
        defer log.close();
        var state = try State.openWriter(test_allocator, &log, host, engine.tip());
        defer state.deinit();
        try expectManagedCut(&state, host);
        try state.compact(&log);
    }
    var log = try journal.Journal.open(test_allocator, io, tmp.dir, store_id, life);
    defer log.close();
    // Without an exclusive live tip, an independent reader must not infer
    // custody of either claim to the historically doubtful position.
    try testing.expectError(error.AmbiguousPlacement, State.load(test_allocator, &log));
    var state = try State.openWriter(test_allocator, &log, host, engine.tip());
    defer state.deinit();
    try expectManagedCut(&state, host);
    try state.placeRows(&log, &.{ rowLine(bob, 2, 2), harborLine(alice, 3, 2) });
    engine.durable = .{ 2, 2 };
    try state.confirmRows(host);
    try testing.expectEqualStrings(exact_receipt, (try state.replay(bob, 2, append_op, request_bytes, host)).row_receipt);
    try testing.expectEqual(Replay.in_doubt, try state.replay(alice, 1, append_op, request_bytes, host));
}

fn expectManagedCut(state: *State, host: Evidence) !void {
    try testing.expectEqual(Replay.in_doubt, try state.replay(alice, 1, append_op, request_bytes, host));
    try testing.expectEqualStrings(exact_receipt, (try state.replay(bob, 1, append_op, request_bytes, host)).row_receipt);
    try testing.expectEqualStrings(exact_receipt, (try state.replay(alice, 2, append_op, request_bytes, host)).row_receipt);
    try testing.expectEqual(Replay.retry, try state.replay(bob, 2, append_op, request_bytes, host));
    try testing.expectEqual(Replay.retry, try state.replay(alice, 3, append_op, request_bytes, host));
}
test "transaction legacy state retires prefixes only after group sync and flushes refusal-only rounds" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var log = try journal.Journal.open(test_allocator, io, tmp.dir, store_id, life);
    defer log.close();
    var engine: Engine = .{ .row_hash = h1 };
    const host = engine.evidence();
    {
        var state = try State.open(test_allocator, &log, host);
        defer state.deinit();
        try state.enroll(&log, alice);
        try state.enroll(&log, bob);
        try state.placeRows(&log, &.{rowLine(alice, 1, 1)});
        try state.confirmRows(host);
        try state.observeAnswer(alice, 1);
        try state.observeAnswer(bob, 1);
        const before = log.sync_count;
        try testing.expectError(error.NumberOutOfOrder, state.stageSeen(bob, 2));
        try state.stageSeen(alice, 1);
        try testing.expectError(error.RequestPending, state.stageSeen(alice, 1));
        try state.stageSeen(bob, 1);
        try testing.expectEqual(before, log.sync_count);
        try testing.expect(state.retains(alice, 1));
        try testing.expectEqual(0, (try state.floors(alice)).seen);
        try testing.expectError(error.NumberOutOfOrder, state.placeRows(&log, &.{rowLine(alice, 1, 2)}));
        try state.placeRows(&log, &.{ rowLine(alice, 2, 2), rowLine(bob, 2, 3) });
        try state.confirmRows(host);
        try state.flushSeen(&log);
        try testing.expectEqual(before + 1, log.sync_count);
        try testing.expect(!state.retains(alice, 1));
        try state.observeAnswer(bob, 2);
        try state.stageSeen(bob, 2);
        try state.flushSeen(&log);
        try testing.expectEqual(before + 2, log.sync_count);
    }
    var reopened = try State.open(test_allocator, &log, host);
    defer reopened.deinit();
    try testing.expectEqual(1, (try reopened.floors(alice)).seen);
    try testing.expectEqual(2, (try reopened.floors(bob)).seen);
    try testing.expect(reopened.retains(alice, 2));
    try testing.expect(!reopened.retains(bob, 2));
}
