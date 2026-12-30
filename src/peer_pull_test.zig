//! A ready peer Inbox carries fragmented signed RU-07 ranges into a real
//! transaction directory. The test host attests the channel and exact head.
const std = @import("std");
const hosts = @import("peer_session_test.zig");
const peer = @import("service/peer_session.zig");
const frames = @import("service/peer_frames.zig");
const Inbox = @import("service/peer_inbox.zig").Inbox;
const records = @import("service/peer_records.zig");
const Pull = @import("service/peer_pull.zig").Pull;
const tx = @import("storage/transaction_commit.zig");
const imports = @import("storage/replica_import.zig");
const check = @import("storage/replica_check.zig");
const codec = @import("storage/replica_codec.zig");
const fx = @import("storage/replica_codec_test.zig");
const log = @import("storage/receipt_log.zig");
const slots = @import("storage/transaction_slots.zig");
const e = std.testing;
const a = e.allocator;
const io = e.io;

pub const scope: tx.types.Scope = .{ .store_id = fx.store_id, .tenant_id = @splat(1), .domain_id = @splat(2) };
pub const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(3), .max_replies = 64, .import_history = .{ .lookup = lookup } };
const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = @splat(4), .authority = config.authority, .read = true, .write = true, .maintain = true };
pub const writer_epoch = 11;
const stream_id = 42;
const max_rows = 4;
const budget: frames.Cost = .{ .wire = 6000, .decoded = 3072, .visits = max_rows + 1 };
const credit: frames.Cost = .{ .wire = 12000, .decoded = 12000, .visits = 2 * (max_rows + 1) };

fn lookup(_: ?*anyopaque, claim: tx.ImportClaim) ?tx.ImportSource {
    if (!claim.scope.eql(scope) or claim.writer_epoch != writer_epoch or !claim.author.eql(fx.name("atlas"))) return null;
    return .{ .local = fx.name("harbor"), .table = check.tableFromDisk(fx.store_id, &fx.example_table) catch return null };
}

pub const Mapping = struct {
    head: *const [codec.head_len]u8,
    live_epoch: u64 = writer_epoch,

    fn current(ptr: *anyopaque, binding: imports.Binding) bool {
        const self: *const Mapping = @ptrCast(@alignCast(ptr));
        return binding.scope.eql(scope) and binding.writer_epoch == self.live_epoch and
            binding.local.eql(fx.name("harbor")) and binding.author.eql(fx.name("atlas"));
    }

    fn headCurrent(ptr: *anyopaque, binding: imports.Binding, head: *const [codec.head_len]u8) bool {
        const self: *const Mapping = @ptrCast(@alignCast(ptr));
        return current(ptr, binding) and std.mem.eql(u8, self.head, head);
    }

    pub fn importer(self: *Mapping, store: *tx.Store, table: check.InForce) imports.Import {
        return .{
            .store = store,
            .access = access,
            .table = table,
            .authority = .{ .context = self, .current = current, .headCurrent = headCurrent },
            .binding = .{ .scope = scope, .local = fx.name("harbor"), .author = fx.name("atlas"), .writer_epoch = writer_epoch, .table = check.TableStamp.fromTable(table) },
        };
    }
};

const Rig = struct {
    authority: hosts.AuthorityFixture,
    carrier: peer.AuthenticatedChannel,
    session: peer.Session = .{},
    agreement: peer.Agreement = undefined,

    fn open(self: *Rig, life: u8) !Inbox {
        return self.openScoped(life, null);
    }

    fn openScoped(self: *Rig, life: u8, authenticated_scope: ?peer.Scope) !Inbox {
        const policy = try hosts.canonicalPolicy();
        var carrier = hosts.carrier(policy, life);
        std.mem.swap(peer.Endpoint, &carrier.local, &carrier.remote);
        carrier.scope = authenticated_scope;
        self.* = .{ .carrier = carrier, .authority = .{ .local = policy, .remote = policy, .confirmed_binding = carrier } };
        const handle = try self.session.bind(carrier, author_fixture.scopedWitness(&self.authority));
        var hellos = try hosts.hellos(carrier, policy);
        for (&hellos) |*hello| hello.credit = .{ .wire = credit.wire, .decoded = credit.decoded, .visits = credit.visits };
        self.agreement = try self.session.negotiate(handle, hellos[0], hellos[1]);
        try self.session.synchronize(handle);
        try self.session.ready(handle);
        var owner = try Inbox.init(a, &self.session, handle, .initiator);
        errdefer owner.disconnect();
        try owner.registerStream(stream_id, credit);
        return owner;
    }

    fn deliver(self: *Rig, inbox: *Inbox, id: u64, body_request: u64, proof: *const [codec.head_len]u8, rows: []const log.Receipt) !frames.Ticket {
        var body_buffer: [3072]u8 = undefined;
        const transfer: records.Records = .{ .request = body_request, .first = rows[0].seq, .prev = rows[0].prev, .proof = proof, .rows = rows };
        const body = try transfer.encode(&body_buffer);
        const boundaries = [4]usize{ 0, body.len / 3, 2 * body.len / 3, body.len };
        var frame_buffer: [frames.max_udp_payload]u8 = undefined;
        for (0..3) |index| {
            const start = boundaries[index];
            const chunk = body[start..boundaries[index + 1]];
            const frame = try frames.encode(&frame_buffer, .{
                .header = .{
                    .version = self.agreement.protocol,
                    .kind = .records,
                    .request_id = id,
                    .stream_id = stream_id,
                    .total = @intCast(body.len),
                    .offset = @intCast(start),
                    .length = @intCast(chunk.len),
                },
                .bytes = chunk,
            }, self.agreement.protocol, self.agreement.frameLimits());
            const received = try inbox.receive(self.carrier.remote.life, frame, frame.len + 34);
            try e.expectEqual(index == 2, received.fragment);
            if (index < 2) try e.expect((try inbox.take()) == null);
        }
        const handed = (try inbox.take()) orelse return error.TestExpectedMessage;
        try e.expectEqual(.local, handed.origin.?);
        try e.expectEqual(id, handed.request.?.id);
        return handed.frame.ticket;
    }
};

fn chain(comptime author: []const u8, body: []const u8) ![4]log.Receipt {
    var rows: [4]log.Receipt = undefined;
    const when = "2026-12-25T00:00:00Z";
    var prev = log.genesis;
    for (&rows, 1..) |*row, seq| {
        row.* = .{ .seq = seq, .prev = prev, .hash = try log.v1.chainHash(a, author, seq, prev, "t", when, body), .kind = "t", .at = when, .body = body };
        prev = row.hash;
    }
    return rows;
}

fn sign(comptime author: []const u8, last: log.Receipt) ![codec.head_len]u8 {
    const signer = try fx.Id.init(author);
    const head: codec.Head = .{ .store_id = fx.store_id, .key = signer.key, .node = fx.name(author), .at = .{ .seq = last.seq, .hash = last.hash } };
    const message = try head.message();
    return message ++ try signer.sign(&message);
}

pub fn loseReply(_: *anyopaque, step: slots.Step) !void {
    if (step == .directory_sync) return error.Injected;
}

test "RU-09 import pull replays a lost publication from a fresh session" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "holder", config, &.{});
    const rows = try chain("atlas", "{\"result\":7}");
    const proof = try sign("atlas", rows[3]);
    var mapping: Mapping = .{ .head = &proof };
    var original_cut: imports.Cut = undefined;
    var lost_life: frames.Life = undefined;
    {
        var store = try tx.open(a, io, tmp.dir, "holder", config);
        defer store.close();
        var rig: Rig = undefined;
        var inbox = try rig.open(1);
        defer inbox.disconnect();
        const importer = mapping.importer(&store, rig.authority.local.table.?);
        original_cut = try importer.current();
        const pulling = try Pull.start(&inbox, importer, original_cut, 1, 1, stream_id, max_rows, budget);
        const ticket = try rig.deliver(&inbox, 1, 1, &proof, &rows);
        try e.expectEqual(0, store.head.generation);
        lost_life = ticket.life;
        store.hook = .{ .context = &mapping, .visit = loseReply };
        try e.expectError(error.OutcomeUnknown, pulling.accept(&inbox, ticket));
    }
    var reopened = try tx.open(a, io, tmp.dir, "holder", config);
    defer reopened.close();
    var rig: Rig = undefined;
    var inbox = try rig.open(2);
    defer inbox.disconnect();
    const importer = mapping.importer(&reopened, rig.authority.local.table.?);
    const cut = try importer.current();
    try e.expectEqual(4, cut.end.seq);
    try e.expectEqual(rows[3].hash, cut.end.hash);
    const pulling = try Pull.start(&inbox, importer, original_cut, 1, 3, stream_id, max_rows, budget);
    const ticket = try rig.deliver(&inbox, 3, 3, &proof, &rows);
    try e.expect(!std.meta.eql(lost_life, ticket.life));
    const replay = try pulling.accept(&inbox, ticket);
    defer replay.deinit(a);
    try e.expect(replay.published.replayed);
    try e.expectEqual(1, replay.published.generation);
    try e.expectEqual(1, reopened.head.live_replies);
    try e.expectEqual(cut, try importer.current());
    try e.expectError(error.RequestInactive, rig.session.checkRequest(pulling.request));
    try e.expect((try inbox.take()) == null);
    try e.expectEqual(max_rows + 1, (try inbox.usage(stream_id)).receive.used.visits);
}

test "RU-09 import pull rejects wrong mapping, body request and corrupt signature" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "holder", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "holder", config);
    defer store.close();
    const rows = try chain("atlas", "{}");
    const proof = try sign("atlas", rows[3]);
    var corrupt = proof;
    corrupt[codec.head_len - 1] ^= 1;
    var mapping: Mapping = .{ .head = &proof };
    {
        var rig: Rig = undefined;
        var inbox = try rig.open(1);
        defer inbox.disconnect();
        const importer = mapping.importer(&store, rig.authority.local.table.?);
        var wrong = importer;
        wrong.binding.author = fx.name("harbor");
        try e.expectError(error.WrongIdentity, Pull.start(&inbox, wrong, .{}, 1, 1, stream_id, max_rows, budget));
        wrong = importer;
        wrong.binding.writer_epoch += 1;
        try e.expectError(error.AccessDenied, Pull.start(&inbox, wrong, .{}, 1, 1, stream_id, max_rows, budget));
        const pulling = try Pull.start(&inbox, importer, .{}, 1, 1, stream_id, max_rows, budget);
        const ticket = try rig.deliver(&inbox, 1, 3, &proof, &rows);
        try e.expectError(error.TransferMismatch, pulling.accept(&inbox, ticket));
        try e.expectError(error.InboxClosed, inbox.take());
    }
    const foreign_rows = try chain("harbor", "{}");
    const foreign_head = try sign("harbor", foreign_rows[3]);
    for ([_]struct { head: *const [codec.head_len]u8, rows: []const log.Receipt, expected: anyerror }{
        .{ .head = &corrupt, .rows = &rows, .expected = error.BadSignature },
        .{ .head = &foreign_head, .rows = &foreign_rows, .expected = error.WrongIdentity },
    }, 2..) |case, life| {
        var rig: Rig = undefined;
        var inbox = try rig.open(@intCast(life));
        defer inbox.disconnect();
        // Attest the mapping independently so the cryptographic check catches
        // the altered signature instead of the host's exact bytes gate.
        mapping.head = case.head;
        const importer = mapping.importer(&store, rig.authority.local.table.?);
        const pulling = try Pull.start(&inbox, importer, .{}, 1, 1, stream_id, max_rows, budget);
        const ticket = try rig.deliver(&inbox, 1, 1, case.head, case.rows);
        try e.expectError(case.expected, pulling.accept(&inbox, ticket));
        try e.expectError(error.InboxClosed, inbox.take());
        try e.expectEqual(imports.Cut{}, try importer.current());
        try e.expectEqual(0, store.head.generation);
        try e.expectEqual(0, store.head.live_replies);
    }
    var rig: Rig = undefined;
    var inbox = try rig.open(4);
    defer inbox.disconnect();
    mapping.head = &proof;
    const importer = mapping.importer(&store, rig.authority.local.table.?);
    const pulling = try Pull.start(&inbox, importer, .{}, 1, 1, stream_id, max_rows, budget);
    const ticket = try rig.deliver(&inbox, 1, 1, &proof, &rows);
    mapping.live_epoch += 1;
    try e.expectError(error.AccessDenied, pulling.accept(&inbox, ticket));
    try e.expectError(error.InboxClosed, inbox.take());
    try e.expectEqual(0, store.head.generation);
}

test "RU-09 import pull quarantines a signed successor with a different predecessor" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "holder", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "holder", config);
    defer store.close();
    const rows = try chain("atlas", "{\"result\":1}");
    const fork = try chain("atlas", "{\"result\":2}");
    const proof = try sign("atlas", rows[1]);
    const contrary = try sign("atlas", fork[3]);
    var mapping: Mapping = .{ .head = &proof };
    var rig: Rig = undefined;
    var inbox = try rig.open(1);
    defer inbox.disconnect();
    const importer = mapping.importer(&store, rig.authority.local.table.?);
    const first = try Pull.start(&inbox, importer, .{}, 1, 1, stream_id, max_rows, budget);
    const first_ticket = try rig.deliver(&inbox, 1, 1, &proof, rows[0..2]);
    const published = try first.accept(&inbox, first_ticket);
    defer published.deinit(a);
    try e.expect(!published.published.replayed);
    const accepted = try importer.current();
    try e.expectEqual(2, accepted.end.seq);
    try e.expectEqual(rows[1].hash, accepted.end.hash);

    mapping.head = &contrary;
    const second = try Pull.start(&inbox, importer, accepted, 2, 3, stream_id, max_rows, budget);
    try e.expectEqual(3, second.fetch.next);
    try e.expectEqual(accepted.end.hash, second.fetch.prev);
    const second_ticket = try rig.deliver(&inbox, 3, 3, &contrary, fork[2..]);
    const decision = try second.accept(&inbox, second_ticket);
    defer decision.deinit(a);
    try e.expect(!decision.quarantined.replayed);
    const cut = try importer.current();
    try e.expect(cut.fenced);
    try e.expectEqual(accepted.end, cut.end);
    try e.expectEqual(2, store.head.generation);
}

const export_log = @import("service/peer_export.zig");
const author_fixture = @import("peer_export_test.zig");
const Reply = @import("service/peer_pull.zig").Reply;
const Sender = struct {
    session: peer.Session = .{},
    trust: hosts.AuthorityFixture = undefined,
    service: export_log.Export = undefined,
    expected: [codec.head_len]u8 = undefined,
    allowed: bool = true,

    fn current(ptr: *anyopaque, binding: export_log.Binding, source: *const export_log.Log, proof: *const [codec.head_len]u8) !codec.Position {
        const self: *Sender = @ptrCast(@alignCast(ptr));
        if (!self.allowed or source != self.service.source or !std.meta.eql(binding, self.service.binding) or
            !std.meta.eql(proof.*, self.expected)) return error.AccessDenied;
        return (try codec.Head.decode(proof)).at;
    }

    fn open(self: *Sender, source: *export_log.Log, proof: [codec.head_len]u8, life: u8) !Inbox {
        return self.openScoped(source, proof, life, null);
    }

    fn openScoped(self: *Sender, source: *export_log.Log, proof: [codec.head_len]u8, life: u8, authenticated_scope: ?peer.Scope) !Inbox {
        const policy = try hosts.canonicalPolicy();
        var channel = hosts.carrier(policy, life);
        channel.scope = authenticated_scope;
        self.* = .{ .expected = proof, .trust = .{ .local = policy, .remote = policy, .confirmed_binding = channel } };
        const handle = try self.session.bind(channel, author_fixture.scopedWitness(&self.trust));
        var reversed = channel;
        std.mem.swap(peer.Endpoint, &reversed.local, &reversed.remote);
        var hello = try hosts.hellos(reversed, policy);
        for (&hello) |*h| h.credit = .{ .wire = credit.wire, .decoded = credit.decoded, .visits = credit.visits };
        _ = try self.session.negotiate(handle, hello[1], hello[0]);
        try self.session.synchronize(handle);
        try self.session.ready(handle);
        var owner = try Inbox.init(a, &self.session, handle, .responder);
        errdefer owner.disconnect();
        try owner.registerStream(stream_id, credit);
        self.service = .{
            .source = source,
            .session = &self.session,
            .handle = handle,
            .table = policy.table.?,
            .binding = .{
                .log = .{ .scope = scope, .author = channel.local.device.node, .writer_epoch = writer_epoch },
                .remote = channel.remote.device.node,
                .table = self.session.policy.?.table,
            },
            .authority = .{ .context = self, .current = current },
        };
        return owner;
    }
};

fn deliverFetch(receiver: *Inbox, sender: *Inbox, pull: Pull) !frames.Ticket {
    var payload: [records.fetch_bytes]u8 = undefined;
    const fetch = try pull.fetch.encode(&payload);
    var out: [frames.header_size + records.fetch_bytes]u8 = undefined;
    const packet = try frames.encode(&out, .{
        .header = .{ .version = receiver.receiver.version, .kind = .fetch, .request_id = pull.request.id, .stream_id = pull.stream, .total = @intCast(fetch.len), .offset = 0, .length = @intCast(fetch.len) },
        .bytes = fetch,
    }, receiver.receiver.version, receiver.receiver.limits);
    try e.expect((try sender.receive(receiver.session.channel.?.local.life, packet, packet.len + 34)).fragment);
    return (try sender.take()).?.frame.ticket;
}

/// Optional cross-build interoperability check. A producer writes only the
/// deterministic public fixture's frames. A consumer predicts each frame
/// independently and feeds the received bytes into the actual Inbox.
const Trace = struct {
    const name = "rural-records-v1.frames";
    mode: enum { local, produce, consume } = .local,
    bytes: [8192]u8 = undefined,
    size: usize = 0,
    pos: usize = 0,

    fn init(self: *Trace) !void {
        const role = std.mem.span(std.c.getenv("RURAL_TEST_RECORDS") orelse return);
        if (std.mem.eql(u8, role, "produce")) {
            self.mode = .produce;
        } else if (std.mem.eql(u8, role, "consume")) {
            self.mode = .consume;
            const file = try std.Io.Dir.cwd().openFile(io, name, .{ .follow_symlinks = false });
            defer file.close(io);
            self.size = try file.readPositionalAll(io, &self.bytes, 0);
            if (self.size == self.bytes.len) return error.TraceTooLong;
        } else return error.BadRole;
    }

    fn pass(self: *Trace, expected: []const u8) ![]const u8 {
        switch (self.mode) {
            .local => return expected,
            .produce => {
                if (expected.len >= self.bytes.len - self.size) return error.TraceTooLong;
                @memcpy(self.bytes[self.size..][0..expected.len], expected);
                self.size += expected.len;
                return expected;
            },
            .consume => {
                if (expected.len > self.size - self.pos) return error.TraceTruncated;
                const packet = self.bytes[self.pos..][0..expected.len];
                try e.expectEqualSlices(u8, expected, packet);
                self.pos += packet.len;
                return packet;
            },
        }
    }

    fn finish(self: *Trace) !void {
        if (self.mode == .consume) try e.expectEqual(self.size, self.pos);
        if (self.mode == .produce) try std.Io.Dir.cwd().writeFile(io, .{
            .sub_path = name,
            .data = self.bytes[0..self.size],
            .flags = .{ .exclusive = true, .permissions = .fromMode(0o600) },
        });
    }
};

test "RU-09 import exchange resumes real author log after partial delivery and midstream revocation" {
    var trace: Trace = .{};
    try trace.init();
    var author = e.tmpDir(.{});
    defer author.cleanup();
    var replica = e.tmpDir(.{});
    defer replica.cleanup();
    var source = try author_fixture.open(author.dir);
    defer source.close();
    try tx.create(a, io, replica.dir, "holder", config, &.{});
    const table = try check.tableFromDisk(fx.store_id, &fx.example_table);
    var end: codec.Position = .empty;
    for (0..4) |_| {
        const row = try source.append("atlas", "event", author_fixture.timestamp, "{}");
        defer log.freeReceipt(a, row);
        end = author_fixture.at(row);
    }
    const proof = try author_fixture.signed("atlas", end);
    var mapping = Mapping{ .head = &proof };
    for (1..4) |life| {
        var store = try tx.open(a, io, replica.dir, "holder", config);
        defer store.close();
        var rig: Rig = undefined;
        var inbox = try rig.open(@intCast(life));
        defer inbox.disconnect();
        var writer: Sender = .{};
        var outbox = try writer.open(&source, proof, @intCast(life));
        defer outbox.disconnect();
        const imp = mapping.importer(&store, table);
        const cut = try imp.current();
        try e.expectEqual(codec.Position.empty, cut.end);
        const pull = try Pull.start(&inbox, imp, cut, 1, 2 * life - 1, stream_id, max_rows, budget);
        const ticket = try deliverFetch(&inbox, &outbox, pull);
        var body: [3072]u8 = undefined;
        var reply = try Reply.prepare(&outbox, ticket, writer.service, &proof, &body);
        var scratch: [206]u8 = undefined;
        var count: usize = 0;
        while (try reply.next(&outbox, &scratch, 34)) |packet| {
            const delivered = try inbox.receive(rig.carrier.remote.life, try trace.pass(packet), packet.len + 34);
            count += 1;
            if (delivered.fragment) break;
            try e.expect((try inbox.take()) == null);
            if (life == 1) break;
            if (life == 2) {
                writer.allowed = false;
                try e.expectError(error.AccessDenied, reply.next(&outbox, &scratch, 34));
                break;
            }
        }
        try e.expectEqual(0, store.head.generation);
        if (life < 3) continue;
        try e.expect(count > 1);
        try e.expectEqual((try outbox.usage(stream_id)).send.used.wire, (try inbox.usage(stream_id)).receive.used.wire);
        const ready = (try inbox.take()).?;
        const decision = try pull.accept(&inbox, ready.frame.ticket);
        defer decision.deinit(a);
        try e.expectEqual(1, decision.published.generation);
        try e.expectEqual((try outbox.usage(stream_id)).send.used, (try inbox.usage(stream_id)).receive.used);
        try e.expectEqual(end, (try imp.current()).end);
    }
    var recovered = try tx.open(a, io, replica.dir, "holder", config);
    defer recovered.close();
    try e.expectEqual(end, (try mapping.importer(&recovered, table).current()).end);
    try trace.finish();
}

test "RU-09 import pull refuses a valid local importer on a guarded foreign tenant or domain" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "holder", config, &.{});
    var store = try tx.open(a, io, tmp.dir, "holder", config);
    defer store.close();
    const rows = try chain("atlas", "{\"result\":7}");
    const proof = try sign("atlas", rows[3]);
    var mapping: Mapping = .{ .head = &proof };
    var foreign_tenant = scope;
    var foreign_domain = scope;
    foreign_tenant.tenant_id[0] ^= 1;
    foreign_domain.domain_id[0] ^= 1;
    for ([_]peer.Scope{ foreign_tenant, foreign_domain }, 1..) |foreign, life| {
        var rig: Rig = undefined;
        var inbox = try rig.openScoped(@intCast(life), foreign);
        defer inbox.disconnect();
        const importer = mapping.importer(&store, rig.authority.local.table.?);
        const cut = try importer.current();
        try importer.authorizeCut(cut);
        try e.expectError(error.WrongScope, Pull.start(&inbox, importer, cut, 1, 1, stream_id, max_rows, budget));
        try e.expectEqual(peer.Phase.draining, rig.session.phase);
        try e.expectEqual(cut, try importer.current());
    }
}

test "RU-09 import exchange refuses a decoded Fetch for a guarded foreign tenant" {
    var author = e.tmpDir(.{});
    defer author.cleanup();
    var replica = e.tmpDir(.{});
    defer replica.cleanup();
    var source = try author_fixture.open(author.dir);
    defer source.close();
    try tx.create(a, io, replica.dir, "holder", config, &.{});
    var store = try tx.open(a, io, replica.dir, "holder", config);
    defer store.close();
    const row = try source.append("atlas", "event", author_fixture.timestamp, "{}");
    defer log.freeReceipt(a, row);
    const proof = try author_fixture.signed("atlas", author_fixture.at(row));
    var mapping: Mapping = .{ .head = &proof };

    var rig: Rig = undefined;
    var inbox = try rig.open(1);
    defer inbox.disconnect();
    var writer: Sender = .{};
    var outbox = try writer.openScoped(&source, proof, 1, scope);
    defer outbox.disconnect();
    const importer = mapping.importer(&store, rig.authority.local.table.?);
    const cut = try importer.current();
    var pull = try Pull.start(&inbox, importer, cut, 1, 1, stream_id, max_rows, budget);
    pull.fetch.log.scope.tenant_id[0] ^= 1;
    const ticket = try deliverFetch(&inbox, &outbox, pull);
    var body: [3072]u8 = @splat(0x7f);
    try e.expectError(error.WrongScope, Reply.prepare(&outbox, ticket, writer.service, &proof, &body));
    try e.expect(std.mem.allEqual(u8, &body, 0x7f));
    try e.expect(outbox.closed);
}
