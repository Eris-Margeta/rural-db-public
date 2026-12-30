//! RU-17 supervised voter experiment. Only the test supervisor connects
//! these ordered streams. All identities and application data are test
//! fixtures. There is no network listener, independent enrollment, remote
//! read lease, production wire format or concurrent campaigning here.
const std = @import("std");
const e = std.testing;
const tx = @import("storage/transaction_commit.zig");
const t = tx.types;
const log = @import("service/register_consensus.zig");
const owner = @import("service/register_local_log.zig");
const wire = @import("register_process_wire.zig");
const app = @import("register_process_fixture.zig");
const replica = log.replica;
const Entry = log.Entry;
const Head = replica.Head;
const ids = [_]t.Id{ app.voters[0].id, app.voters[1].id, app.voters[2].id };
const Round = enum(u8) { lose = 1, elect = 2, rejoin = 3, repair = 4, reelect = 5 };
const leaf = "voter-private";
const Stream = struct {
    reader: *std.Io.Reader,
    writer: *std.Io.Writer,

    fn send(self: Stream, role: u8, payload: []const u8) !void {
        var header: [5]u8 = undefined;
        header[0] = role;
        std.mem.writeInt(u32, header[1..], @intCast(payload.len), .little);
        try self.writer.writeAll(&header);
        try self.writer.writeAll(payload);
        try self.writer.flush();
    }

    const Frame = struct { tag: u8, payload: []const u8 };

    fn next(self: Stream, role: u8, buffer: []u8) !?Frame {
        var header: [5]u8 = undefined;
        const n = try self.reader.readSliceShort(&header);
        if (n == 0) return null;
        if (n != header.len or (header[0] != role and header[0] != std.ascii.toLower(role))) return error.InvalidFrame;
        const length = std.mem.readInt(u32, header[1..], .little);
        if (length == 0) return error.LostResponse;
        if (length > buffer.len) return error.InvalidFrame;
        try self.reader.readSliceAll(buffer[0..length]);
        return .{ .tag = header[0], .payload = buffer[0..length] };
    }

    fn exact(self: Stream, role: u8, bytes: []u8) !void {
        const frame = try self.next(role, bytes) orelse return error.Closed;
        if (frame.tag != role or frame.payload.len != bytes.len) return error.InvalidFrame;
    }
};

const objects = @import("storage/restore_object.zig");
const slots = @import("storage/transaction_slots.zig");

// Lowercase tags carry pulls inside a pending proposal. Uppercase
// requests fetch an already accepted boundary during follower recovery.
const Transfer = struct {
    channel: Stream,
    tag: u8,
    voter: t.Id,
    tip: t.Hash,
    serial: u64 = 0,
    probes: u64 = 0,
    bytes: u64 = 0,
    split: bool = false,

    fn source(self: *Transfer) objects.Stream {
        return .{ .context = self, .size = probe, .read = read };
    }
    fn probe(ctx: *anyopaque, hash: t.Hash) !u64 {
        const self: *Transfer = @ptrCast(@alignCast(ctx));
        return self.pull(hash, 0, 0, &.{});
    }
    fn read(ctx: *anyopaque, hash: t.Hash, total: u64, offset: u64, out: []u8) !usize {
        const self: *Transfer = @ptrCast(@alignCast(ctx));
        var n: usize = 0;
        while (n < out.len) {
            const take = @min(out.len - n, wire.max_chunk);
            _ = try self.pull(hash, total, offset + n, out[n..][0..take]);
            n += take;
        }
        return n;
    }
    fn pull(self: *Transfer, hash: t.Hash, total: u64, offset: u64, out: []u8) !u64 {
        self.serial = try std.math.add(u64, self.serial, 1);
        const request = wire.Fetch{ .serial = self.serial, .voter = self.voter, .tip = self.tip, .address = hash, .total = total, .offset = offset, .length = @intCast(out.len) };
        try self.channel.send(self.tag, &try request.encode());
        var bytes: [wire.Chunk.max_size]u8 = undefined;
        const frame = try self.channel.next(self.tag, &bytes) orelse return error.Closed;
        if (frame.tag != self.tag) return error.InvalidFrame;
        const chunk = try wire.Chunk.decode(frame.payload, request);
        @memcpy(out, chunk.bytes);
        self.bytes += out.len;
        if (out.len == 0) self.probes += 1;
        if (offset > 0) self.split = true;
        return chunk.total;
    }

    fn respondTo(self: *Transfer, raw: []const u8, donor: objects.Stream) !void {
        self.serial = try std.math.add(u64, self.serial, 1);
        const req = try wire.Fetch.decode(raw);
        if (!std.meta.eql(req.voter, self.voter) or !std.meta.eql(req.tip, self.tip) or
            req.serial != self.serial) return error.WrongVoterRequest;
        var response: [wire.Chunk.max_size]u8 = undefined;
        var buffer: [wire.max_chunk]u8 = undefined;
        const part = buffer[0..req.length];
        const total = if (req.length == 0) try donor.size(donor.context, req.address) else blk: {
            if (try donor.read(donor.context, req.address, req.total, req.offset, part) != part.len)
                return error.UnverifiedDonor;
            break :blk req.total;
        };
        const chunk = wire.Chunk{ .request = req, .total = total, .bytes = part };
        try self.channel.send(self.tag, try chunk.encode(&response));
        self.bytes += part.len;
        if (req.length == 0) self.probes += 1;
        if (req.offset > 0) self.split = true;
    }

    fn check(self: Transfer) !void {
        try e.expect(self.probes > 1 and self.bytes > wire.max_chunk and self.split);
        std.debug.print("\nRU-17 transfer={c} objects={d} bytes={d} frames={d}\n", .{ self.tag, self.probes, self.bytes, self.serial });
    }
};

fn settings(i: usize) tx.Config {
    return .{
        .scope = .{ .store_id = @splat(@intCast(80 + i)), .tenant_id = @splat(18), .domain_id = @splat(19) },
        .epoch = 8,
        .authority = @splat(20),
        .max_replies = 16,
    };
}

fn caller(i: usize) tx.Access {
    const cfg = settings(i);
    return .{ .scope = cfg.scope, .epoch = cfg.epoch, .authority = cfg.authority, .client = ids[i], .read = true, .write = true, .maintain = true };
}

const Authority = struct {
    i: usize,
    fixture: *const app.Fixture,
    round: Round,

    fn allowTransfer(context: *anyopaque, identity: tx.writer.Identity, target: slots.Slot, _: t.Hash) bool {
        const self: *const Authority = @ptrCast(@alignCast(context));
        return (self.i != 0 or self.round == .repair or self.round == .reelect) and
            std.meta.eql(identity, self.fixture.identity) and std.meta.eql(target, self.fixture.decision.slot);
    }

    fn donor(self: *Authority, dir: std.Io.Dir, budget: *objects.Budget) !tx.Donor {
        return app.Fixture.staged(dir, .{
            .identity = self.fixture.identity,
            .target = self.fixture.decision.slot,
            .context = self,
            .allow = allowTransfer,
            .budget = budget,
        });
    }

    fn accepts(self: Authority, entry: Entry) bool {
        return std.meta.eql(entry, self.fixture.barrier) or std.meta.eql(entry, self.fixture.decision) or
            std.meta.eql(entry, self.fixture.tip) or (self.round == .reelect and std.meta.eql(entry, self.fixture.fresh));
    }

    fn allow(ctx: *anyopaque, attempt: replica.Check) bool {
        const self: *const Authority = @ptrCast(@alignCast(ctx));
        if (!std.meta.eql(attempt.voter, ids[self.i]) or !std.meta.eql(attempt.cluster, app.cluster) or
            !std.meta.eql(attempt.configuration, self.fixture.barrier.configuration)) return false;
        if (attempt.kind == .inspect and attempt.entry == null) return true;
        const max_term: u64 = if (self.round == .reelect) self.fixture.fresh.term else self.fixture.tip.term;
        if (attempt.term < self.fixture.barrier.term or attempt.term > max_term) return false;
        if (attempt.kind == .learn and (self.round != .repair or self.i != 0)) return false;
        if (attempt.leader) |leader| {
            const expected = if (attempt.term == self.fixture.tip.term) ids[1] else ids[0];
            if (!std.meta.eql(leader, expected)) return false;
        }
        if (attempt.entry) |address| {
            for ([_]Entry{ self.fixture.barrier, self.fixture.decision, self.fixture.tip, self.fixture.fresh }) |item| {
                if (self.accepts(item) and std.meta.eql(address, item.address() catch return false)) return true;
            }
            return false;
        }
        return true;
    }
};

fn respond(source: replica.Replica, req: wire.Request) !wire.Reply {
    var reply = wire.Reply{ .serial = req.serial, .voter = req.voter, .op = req.op };
    switch (req.op) {
        .current => reply.head = try source.current(),
        .at => reply.entry = try source.at(req.index),
        .observe => reply.head = try source.observe(req.prior.?, req.term),
        .vote => reply.head = try source.vote(req.prior.?, req.leader.?, req.entry),
        .append => {
            if (req.entry.?.kind != .barrier) return error.MissingSource;
            reply.head = try source.append(req.prior.?, req.entry.?);
        },
    }
    return reply;
}

fn serve(stream: Stream, i: usize, round: Round, fixture: *const app.Fixture) !void {
    const cfg = settings(i);
    const dir = std.Io.Dir.cwd();
    if (round == .lose) try tx.create(e.allocator, e.io, dir, leaf, cfg, &.{});
    var control = try tx.open(e.allocator, e.io, dir, leaf, cfg);
    defer control.close();
    var authority = Authority{ .i = i, .fixture = fixture, .round = round };
    const source = replica.Replica{ .store = &control, .access = caller(i), .identity = fixture.identity, .configuration = app.roster, .cluster = app.cluster, .policy = .{ .context = &authority, .allow = Authority.allow } };
    const role: u8 = @intCast('A' + i);
    var budget = app.transfer_budget;
    var active: ?tx.Donor = null;
    defer if (active) |*copy| copy.close();
    if (round != .lose and i != 0) {
        // Reconfirm the accepted data is still present before voting
        // again. No ordinary opening of this inactive replica is needed.
        const h = try source.current();
        const expected = if (round == .elect) fixture.decision else fixture.tip;
        try e.expectEqualDeep(@as(?Entry, expected), h.last);
        try fixture.checkInactive(dir);
        active = try authority.donor(dir, &budget);
    }
    var recovering = Transfer{ .channel = stream, .tag = role, .voter = ids[i], .tip = try fixture.tip.address() };
    var serial: u64 = 0;
    var request: [wire.Request.size]u8 = undefined;
    while (try stream.next(role, &request)) |frame| {
        if (frame.tag != role) return error.InvalidFrame;
        if (frame.payload.len == wire.Fetch.size) {
            if ((round != .elect and round != .repair) or role != 'C') return error.WrongVoterRequest;
            const h = try source.current();
            if (h.term != fixture.tip.term or !std.meta.eql(h.leader, @as(?t.Id, fixture.tip.leader)) or
                !std.meta.eql(h.last, @as(?Entry, fixture.tip)) or !source.permits(fixture.tip) or
                !std.meta.eql(try source.at(fixture.decision.index), @as(?Entry, fixture.decision))) return error.UnconfirmedPrefix;
            try recovering.respondTo(frame.payload, active.?.stream());
            continue;
        }
        serial = try std.math.add(u64, serial, 1);
        const req = try wire.Request.decode(frame.payload);
        if (!std.meta.eql(req.voter, ids[i]) or req.serial != serial) return error.WrongVoterRequest;
        if (round == .repair and req.op != .current and req.op != .at) return error.WrongVoterRequest;
        const result = if (req.op == .append and req.entry.?.kind == .decision) blk: {
            if (round != .lose or i == 0 or !std.meta.eql(req.entry.?, fixture.decision) or
                !std.meta.eql(req.prior.?, try source.current()) or
                !std.meta.eql(req.prior.?.last, @as(?Entry, fixture.barrier)) or
                req.prior.?.term != fixture.barrier.term or
                !std.meta.eql(req.prior.?.leader, @as(?t.Id, fixture.barrier.leader))) return error.WrongVoterRequest;
            var incoming = Transfer{ .channel = stream, .tag = std.ascii.toLower(role), .voter = ids[i], .tip = try fixture.decision.address() };
            const head = try fixture.receive(dir, source, req.prior.?, incoming.source());
            try incoming.check();
            break :blk wire.Reply{ .op = req.op, .voter = req.voter, .serial = req.serial, .head = head };
        } else try respond(source, req);
        // C closes after committing the application decision locally,
        // before any bytes of its reply. A has not seen this decision.
        if (round == .lose and role == 'C' and req.op == .append and req.entry.?.kind == .decision) {
            try e.expectEqualDeep(fixture.decision, (try source.current()).last.?);
            try e.expectEqual(4, control.directory.slot.generation);
            return;
        }
        try stream.send(role, &try result.encode());
    }
    if (serial == 0 or (round == .lose and role == 'C')) return error.MissedInterruption;
    if ((round == .elect or round == .repair) and role == 'C') try recovering.check();
    const final = try source.current();
    const expected = if (i == 0) fixture.barrier else switch (round) {
        .lose => fixture.decision,
        .reelect => fixture.fresh,
        else => fixture.tip,
    };
    try e.expectEqualDeep(@as(?Entry, expected), final.last);
    const generation: u64 = if (i == 0) 3 else switch (round) {
        .lose => 4,
        .reelect => 10,
        else => 7,
    };
    try e.expectEqual(generation, control.directory.slot.generation);
    try e.expectEqual(generation, final.revision);
}

const Connection = struct {
    io: std.Io,
    channel: Stream,
    authority: Authority,
    serial: u64 = 0,
    lost: bool = false,
    origin: ?objects.Stream = null,
    local_voter: ?replica.Replica = null,

    fn exchange(self: *Connection, command: wire.Request) !wire.Reply {
        if (self.lost) return error.Disconnected;
        if (self.local_voter) |local| return respond(local, command);
        errdefer self.lost = true;
        self.serial = try std.math.add(u64, self.serial, 1);
        var request = command;
        request.serial = self.serial;
        const role: u8 = @intCast('A' + self.authority.i);
        try self.channel.send(role, &try request.encode());
        var bytes: [wire.Reply.size]u8 = undefined;
        const proposal = request.op == .append and request.entry.?.kind == .decision;
        var outgoing = Transfer{ .channel = self.channel, .tag = std.ascii.toLower(role), .voter = request.voter, .tip = try self.authority.fixture.decision.address() };
        const reply = while (try self.channel.next(role, &bytes)) |frame| {
            if (frame.tag == role) break try wire.Reply.decode(frame.payload);
            if (!proposal or self.authority.i == 0) return error.UnexpectedReply;
            try outgoing.respondTo(frame.payload, self.origin orelse return error.MissingSource);
        } else return error.Closed;
        if (proposal) try outgoing.check();
        if (!std.meta.eql(reply.voter, request.voter) or reply.serial != request.serial or reply.op != request.op) return error.UnexpectedReply;
        if (reply.entry) |entry| {
            if (entry.index != request.index or !self.authority.accepts(entry)) return error.WrongEntry;
        }
        if (reply.head) |h| {
            if (h.last) |entry| if (!self.authority.accepts(entry)) return error.WrongEntry;
        }
        return reply;
    }
};

const Source = struct {
    store: *Connection,
    access: tx.Access,
    identity: tx.writer.Identity,
    configuration: log.majority.Configuration = app.roster,
    cluster: t.Id = app.cluster,

    fn request(self: Source, op: wire.Op) wire.Request {
        return .{ .op = op, .serial = 0, .voter = self.access.client };
    }
    pub fn current(self: Source) !Head {
        return (try self.store.exchange(self.request(.current))).head.?;
    }
    pub fn at(self: Source, index: u64) !?Entry {
        var q = self.request(.at);
        q.index = index;
        return (try self.store.exchange(q)).entry;
    }
    pub fn historyAt(self: Source, index: u64) !?Entry {
        if (self.store.local_voter) |local| return local.historyAt(index);
        return self.at(index);
    }
    pub fn observe(self: Source, prior: Head, term: u64) !Head {
        var q = self.request(.observe);
        q.prior = prior;
        q.term = term;
        return (try self.store.exchange(q)).head.?;
    }
    pub fn vote(self: Source, prior: Head, leader: t.Id, last: ?Entry) !Head {
        var q = self.request(.vote);
        q.prior = prior;
        q.leader = leader;
        q.entry = last;
        return (try self.store.exchange(q)).head.?;
    }
    pub fn append(self: Source, prior: Head, entry: Entry) !Head {
        var q = self.request(.append);
        q.prior = prior;
        q.entry = entry;
        return (try self.store.exchange(q)).head.?;
    }
    pub fn permits(self: Source, entry: Entry) bool {
        if (self.store.local_voter) |local| return local.permits(entry);
        return !self.store.lost and self.store.authority.accepts(entry);
    }
};

fn coordinate(stream: Stream, round: Round, fixture: *const app.Fixture, origin: ?objects.Stream) !void {
    const dir = std.Io.Dir.cwd();
    var connections: [3]Connection = undefined;
    var sources: [3]Source = undefined;
    for (0..3) |i| {
        connections[i] = .{ .io = e.io, .channel = stream, .origin = origin, .authority = .{ .i = i, .fixture = fixture, .round = round } };
        sources[i] = .{ .store = &connections[i], .access = caller(i), .identity = fixture.identity };
    }
    const peers = ids[1..3];
    var control: ?tx.Store = null;
    defer if (control) |*store| store.close();
    var detached: replica.Replica = undefined;
    if (round == .repair or round == .reelect) {
        control = try tx.open(e.allocator, e.io, dir, leaf, settings(0));
        detached = .{ .store = &control.?, .access = caller(0), .identity = fixture.identity, .configuration = app.roster, .cluster = app.cluster, .policy = .{ .context = &connections[0].authority, .allow = Authority.allow } };
        if (round == .reelect) connections[0].local_voter = detached;
    }
    var log_owner = try owner.Coordinator(Source).init(switch (round) {
        .elect, .repair => sources[1..3],
        .reelect => sources[0..2],
        else => &sources,
    });
    try e.expectEqual(3, log_owner.configuration().current.len);
    switch (round) {
        .lose => {
            try fixture.enroll(dir, log_owner.policy());
            try log_owner.campaign(&ids, 1, ids[0]);
            try log_owner.replicate(&ids, fixture.barrier);
            const order = [_]t.Id{ ids[1], ids[2], ids[0] };
            try e.expectError(error.LostResponse, log_owner.replicate(&order, fixture.decision));
            try e.expect(connections[2].lost);
            // Check the failed endpoint first. No additional frame may
            // use the shared stream after a lost response.
            const disconnected = [_]t.Id{ ids[2], ids[1], ids[0] };
            try e.expectError(error.Disconnected, log_owner.pin(&disconnected, fixture.decision, null));
            var buffer: [3]log.majority.Vote = undefined;
            try e.expectError(error.UnconfirmedPrefix, log_owner.evidence(fixture.decision, &buffer));
            return;
        },
        .elect => {
            try e.expectError(error.NoMajority, log_owner.campaign(peers[0..1], 2, ids[1]));
            try e.expectError(error.MissingLeader, log_owner.pin(peers, fixture.decision, null));
            for (sources[1..]) |source| {
                const h = try source.current();
                try e.expectEqualDeep(@as(?Entry, fixture.decision), h.last);
                try e.expectEqual(4, h.revision);
            }
            try log_owner.campaign(peers, 2, ids[1]);
            try e.expectError(error.UnconfirmedPrefix, log_owner.pin(peers, fixture.tip, fixture.decision));
            try log_owner.replicate(peers, fixture.tip);
        },
        .rejoin => {
            try e.expectError(error.StaleTerm, log_owner.campaign(&ids, 1, ids[0]));
            try e.expectError(error.StaleLog, log_owner.campaign(&ids, 3, ids[0]));
            try e.expectError(error.StaleTerm, log_owner.pin(&ids, fixture.barrier, null));
            try log_owner.campaign(peers, 2, ids[1]);
            try log_owner.replicate(peers, fixture.tip);
        },
        .repair => {
            var incoming = Transfer{ .channel = stream, .tag = 'C', .voter = ids[2], .tip = try fixture.tip.address() };
            try fixture.repair(dir, &log_owner, peers, detached, incoming.source());
            try incoming.check();
            var budget = app.transfer_budget;
            var prepared = try connections[0].authority.donor(dir, &budget);
            prepared.close();
            try fixture.enroll(dir, log_owner.policy());
            return;
        },
        .reelect => {
            try fixture.checkLearned(detached, 5, fixture.tip);
            try fixture.checkInactive(dir);
            {
                var budget = app.transfer_budget;
                var prepared = try connections[0].authority.donor(dir, &budget);
                defer prepared.close();
            }
            const restored = ids[0..2];
            try e.expectError(error.UnconfirmedPrefix, log_owner.pin(restored, fixture.tip, null));
            try e.expectError(error.ReelectionRequired, log_owner.campaign(restored, fixture.tip.term, fixture.tip.leader));
            try log_owner.campaign(restored, fixture.fresh.term, fixture.fresh.leader);
            try e.expectError(error.UnconfirmedPrefix, log_owner.pin(restored, fixture.fresh, null));
            try log_owner.replicate(restored, fixture.fresh);
            try e.expectEqual(8, detached.store.directory.slot.generation);
            try e.expectEqualDeep(@as(?Entry, fixture.fresh), try detached.at(fixture.fresh.index));
            try e.expectEqual(@as(?Entry, null), try detached.at(fixture.tip.index));
            try e.expectEqual(@as(?Entry, null), try detached.at(fixture.decision.index));
            {
                var session = try log_owner.pinSession(restored, fixture.fresh);
                defer session.release();
                try session.setAncestor(fixture.decision);
                var buffer: [3]log.majority.Vote = undefined;
                try e.expectError(error.UnconfirmedPrefix, session.evidence(fixture.decision, &buffer));
                try e.expectError(error.UnconfirmedPrefix, session.setBoundary(fixture.decision));
            }
            try fixture.verifyReelected(dir, &log_owner, restored);
            return;
        },
    }
    var incoming = Transfer{ .channel = stream, .tag = 'C', .voter = ids[2], .tip = try fixture.tip.address() };
    try fixture.verify(dir, &log_owner, peers, if (round == .elect) incoming.source() else null, &connections[2].lost);
    if (round == .elect) try incoming.check();
    const policy = log_owner.policy();
    try e.expect(!policy.current(policy.context, try fixture.tip.address()));
}

test "RU-17 voter process supervises a lost application decision across elections" {
    const name = e.environ.getPosix("RURAL_VOTER_ROLE") orelse return error.MissingRole;
    const round_text = e.environ.getPosix("RURAL_VOTER_ROUND") orelse return error.MissingRound;
    if (round_text.len != 1 or round_text[0] < '1' or round_text[0] > '5') return error.InvalidRound;
    const round: Round = @enumFromInt(round_text[0] - '0');
    const coordinator = std.mem.eql(u8, name, "owner");
    if (!coordinator and (name.len != 1 or name[0] < 'A' or name[0] > 'C' or
        ((round == .elect or round == .repair) and name[0] == 'A') or (round == .reelect and name[0] != 'B'))) return error.InvalidRole;
    var input_buffer: [4096]u8 = undefined;
    var output_buffer: [4096]u8 = undefined;
    var input = std.Io.File.stdin().readerStreaming(e.io, &input_buffer);
    var output = std.Io.File.stdout().writerStreaming(e.io, &output_buffer);
    const stream = Stream{ .reader = &input.interface, .writer = &output.interface };
    const dir = std.Io.Dir.cwd();
    if (coordinator and round == .lose) {
        var tmp = e.tmpDir(.{});
        defer tmp.cleanup();
        var original = app.Origin{};
        const reference = try original.create(tmp.dir);
        defer original.close();
        const fixture = try app.Fixture.open(dir, reference);
        for ("ABC") |role| {
            try stream.send(role, &reference);
            var expected: t.Hash = undefined;
            try stream.exact(role, &expected);
            try e.expectEqualDeep(try fixture.decision.address(), expected);
        }
        try coordinate(stream, round, &fixture, original.copy.stream());
    } else if (coordinator) {
        const fixture = try app.Fixture.open(dir, null);
        try coordinate(stream, round, &fixture, null);
    } else {
        const role = name[0];
        var ref: app.Reference = undefined;
        if (round == .lose) try stream.exact(role, &ref);
        const fixture = try app.Fixture.open(dir, if (round == .lose) ref else null);
        if (round == .lose) try stream.send(role, &try fixture.decision.address());
        try serve(stream, role - 'A', round, &fixture);
    }
    std.debug.print("\nRU-17 role={s} round={s} PASS\n", .{ name, round_text });
}
