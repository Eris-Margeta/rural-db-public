//! Two transaction directories connected through authenticated-session
//! fixtures. Every Want and Part travels through the real frame receiver.
const std = @import("std");
const hosts = @import("peer_session_test.zig");
const scope_fixture = @import("peer_export_test.zig");
const peer = @import("service/peer_session.zig");
const frames = @import("service/peer_frames.zig");
const Inbox = @import("service/peer_inbox.zig").Inbox;
const transfer = @import("service/object_transfer.zig");
const wire = transfer.wire;
const tx = @import("storage/transaction_commit.zig");
const fx = @import("storage/replica_codec_test.zig");
const writer = @import("storage/large_writer.zig");
const media = @import("storage/large_object.zig");
const arena = @import("storage/arena.zig");
const up = @import("storage/large_upload.zig");
const slots = @import("storage/transaction_slots.zig");
const t = tx.types;
const e = std.testing;
const a = e.allocator;
const io = e.io;
const size = media.min_part_size;
pub const scope: t.Scope = .{ .store_id = fx.store_id, .tenant_id = @splat(1), .domain_id = @splat(2) };
const config: tx.Config = .{ .scope = scope, .epoch = 7, .authority = @splat(3), .max_replies = 256 };
pub const access: tx.Access = .{ .scope = scope, .epoch = config.epoch, .client = @splat(4), .authority = config.authority, .read = true, .write = true, .maintain = true };
const small_seed: tx.Seed = .{ .resource = .{ .account_id = @splat(6), .unit_id = @splat(7) }, .id = @splat(8), .maximum = 4 << 20 };
pub const seed: tx.Seed = .{ .resource = small_seed.resource, .id = small_seed.id, .maximum = 6 << 30 };
const credit: frames.Cost = .{ .wire = 256 << 10, .decoded = 200 << 10, .visits = 100 };
const budget: frames.Cost = .{ .wire = 18 << 10, .decoded = 12 << 10, .visits = 3 };
pub const stream = 42;
const confirmation_credit: frames.Cost = .{ .wire = 256 << 10, .decoded = 256 << 20, .visits = 8192 };
pub const large_credit: frames.Cost = .{ .wire = 6 << 30, .decoded = 12 << 30, .visits = 128 << 10 };
pub const large_budget: frames.Cost = .{
    .wire = 10 << 20,
    .decoded = frames.max_part_data + frames.max_part_descriptors,
    .visits = 16,
};
pub const source_pin: t.Id = @splat(12);

pub const Side = struct {
    evidence: hosts.AuthorityFixture,
    session: peer.Session,
    inbox: Inbox,

    pub fn open(self: *Side, life: u8, role: frames.Role) !void {
        return self.openScoped(life, role, null);
    }

    pub fn openScoped(self: *Side, life: u8, role: frames.Role, authenticated_scope: ?peer.Scope) !void {
        return self.openProfile(life, role, authenticated_scope, false, false);
    }

    /// Synthetic authority for sequential Wants on a fresh stream life.
    pub fn openLarge(self: *Side, life: u8, role: frames.Role) !void {
        return self.openProfile(life, role, scope, true, true);
    }

    fn openProfile(self: *Side, life: u8, role: frames.Role, authenticated_scope: ?peer.Scope, large: bool, confirm: bool) !void {
        const policy = try hosts.canonicalPolicy();
        var c = hosts.carrier(policy, if (large) 1 else life);
        if (large) {
            c.incarnation = life;
            c.binding = @splat(life);
            c.local.life[0] = life;
            c.remote.life[0] = life;
            c.outer_payload = frames.max_outer_payload;
        }
        const ceiling = if (large) large_credit else if (confirm) confirmation_credit else credit;
        if (role == .initiator) std.mem.swap(peer.Endpoint, &c.local, &c.remote);
        c.scope = authenticated_scope;
        self.session = .{};
        self.evidence = .{ .local = policy, .remote = policy, .confirmed_binding = c };
        const handle = try self.session.bind(c, scope_fixture.scopedWitness(&self.evidence));
        var hellos = try hosts.hellos(c, policy);
        for (&hellos) |*h| {
            h.objects = peer.rlo1;
            if (confirm) h.features = &.{
                .{ .name = "atomic", .protocols = .{ .min = 2, .max = 3 } },
                .{ .name = "custody", .protocols = .{ .min = 2, .max = 5 } },
                .{ .name = peer.object_confirmation, .protocols = .{ .min = 2, .max = 3 } },
            };
            if (large) {
                h.limits = .{ .outer_payload = frames.max_outer_payload };
            } else {
                h.limits.part_body = 16384;
                h.limits.in_flight_decoded = 2 << 20;
            }
            h.credit = .{ .wire = ceiling.wire, .decoded = ceiling.decoded, .visits = ceiling.visits };
        }
        _ = try self.session.negotiate(handle, hellos[0], hellos[1]);
        try self.session.synchronize(handle);
        try self.session.ready(handle);
        self.inbox = try Inbox.init(a, &self.session, handle, role);
        errdefer self.inbox.disconnect();
        try self.inbox.registerStream(stream, ceiling);
    }

    pub fn receive(self: *Side, frame: []const u8) !bool {
        const message = try self.inbox.receive(self.inbox.receiver.life, frame, frame.len + 34);
        return message.fragment;
    }
};

pub const Permissions = struct {
    ref: wire.Ref,
    deny: ?transfer.Action = null,

    pub fn allow(ptr: *anyopaque, c: peer.AuthenticatedChannel, action: transfer.Action, ref: wire.Ref, _: ?u64) bool {
        const self: *Permissions = @ptrCast(@alignCast(ptr));
        if (self.deny == action or !std.meta.eql(ref, self.ref)) return false;
        const sending = action == .send or action == .confirm;
        return c.local.device.node.eql(fx.name(if (sending) "atlas" else "harbor")) and
            c.remote.device.node.eql(fx.name(if (sending) "harbor" else "atlas"));
    }

    pub fn authority(self: *Permissions) transfer.Authority {
        return .{ .context = self, .allow = allow };
    }

    pub fn owner(self: *Permissions, store: *tx.Store) transfer.Owner {
        return .{ .store = store, .access = access, .pin_id = source_pin, .ref = self.ref, .authority = self.authority() };
    }

    pub fn destination(self: *Permissions, store: *tx.Store) transfer.Destination {
        const ref = self.ref;
        return .{ .ref = ref, .authority = self.authority(), .upload = .{
            .store = store,
            .access = access,
            .spec = .{
                .id = @splat(9),
                .result_pin = @splat(10),
                .source = transfer.source(ref),
                .length = ref.length,
                .part_size = ref.part_size,
                .raw_blake3 = ref.raw_blake3,
                .class = ref.class,
                .resource = seed.resource,
                .parent = seed.id,
            },
        } };
    }
};

fn publish(store: *tx.Store, length: usize) !wire.Ref {
    var buf: [size]u8 = undefined;
    return publishWithBuffer(store, length, &buf);
}

fn publishWithBuffer(store: *tx.Store, length: usize, buf: []u8) !wire.Ref {
    const part_size: u32 = @intCast(buf.len);
    var w = try writer.Writer.init(a, &store.directory.data, .{ .part_size = part_size, .expected_length = length });
    defer w.deinit();
    var random = std.Random.DefaultPrng.init(732);
    var left = length;
    while (left != 0) {
        const n = @min(left, buf.len);
        random.random().bytes(buf);
        try w.write(buf[0..n]);
        left -= n;
    }
    const result = try w.finish();
    const pin: t.Pin = .{ .id = source_pin, .kind = .rlo1, .root = result.root, .owner = access.client, .op = .acquire };
    (try store.commit(access, .{ .scope = scope, .client = access.client, .epoch = config.epoch, .serial = 1, .pins = &.{pin}, .reply = result.root })).deinit(a);
    return .{ .scope = scope, .root = result.root, .generation = 3, .length = result.length, .part_size = part_size, .raw_blake3 = result.raw_blake3, .class = .model };
}

const Link = struct {
    holder: Side,
    author: Side,
    body: [12 << 10]u8 = undefined,
    frame: [frames.max_udp_payload]u8 = undefined,
    pull: transfer.Pull = undefined,
    reply: transfer.Reply = undefined,

    fn open(self: *Link, life: u8) !void {
        try self.holder.open(life, .initiator);
        errdefer self.holder.inbox.disconnect();
        try self.author.open(life, .responder);
    }

    fn close(self: *Link) void {
        self.holder.inbox.disconnect();
        self.author.inbox.disconnect();
    }

    fn openConfirmation(self: *Link, life: u8) !void {
        try self.holder.openProfile(life, .initiator, scope, false, true);
        errdefer self.holder.inbox.disconnect();
        try self.author.openProfile(life, .responder, scope, false, true);
    }

    fn probe(self: *Link, permissions: *Permissions, epoch: u64) !transfer.Confirmation {
        var buffer: [transfer.Confirmation.frame_size]u8 = undefined;
        const request = try transfer.Confirmation.start(&self.author.inbox, permissions.authority(), permissions.ref, epoch, 2, stream, 1024, &buffer);
        try e.expect(try self.holder.receive(&buffer));
        return request;
    }

    fn response(self: *Link, dest: transfer.Destination, allowance: frames.Cost) !transfer.ConfirmationReply {
        const message = (try self.holder.inbox.take()).?;
        return transfer.ConfirmationReply.prepare(&self.holder.inbox, message.frame.ticket, dest, allowance, &self.frame, 34);
    }

    fn prepare(self: *Link, dest: transfer.Destination, owner: transfer.Owner, index: u64, serial: u64, id: u64) !void {
        return self.prepareWithBuffers(dest, owner, index, serial, id, budget, &self.body, &self.frame);
    }

    fn prepareWithBuffers(self: *Link, dest: transfer.Destination, owner: transfer.Owner, index: u64, serial: u64, id: u64, allowance: frames.Cost, body_buffer: []u8, frame_buffer: []u8) !void {
        self.pull = try dest.start(&self.holder.inbox, index, serial, id, stream, allowance);
        var scratch: [wire.want_bytes]u8 = undefined;
        const body = try self.pull.want.encode(&scratch);
        const receiver = &self.holder.inbox.receiver;
        const frame = try frames.encode(frame_buffer, .{ .header = .{
            .version = receiver.version,
            .kind = .want,
            .request_id = id,
            .stream_id = stream,
            .total = @intCast(body.len),
            .offset = 0,
            .length = @intCast(body.len),
        }, .bytes = body }, receiver.version, receiver.limits);
        try e.expect(try self.author.receive(frame));
        const request = (try self.author.inbox.take()).?;
        self.reply = try transfer.Reply.prepare(&self.author.inbox, request.frame.ticket, owner, body_buffer);
    }

    fn deliver(self: *Link) !frames.Ticket {
        return self.deliverWithBuffer(&self.frame);
    }

    fn deliverWithBuffer(self: *Link, buffer: []u8) !frames.Ticket {
        var complete = false;
        while (try self.reply.next(&self.author.inbox, buffer, 34)) |frame| {
            try e.expect(!complete);
            complete = try self.holder.receive(frame);
        }
        try e.expect(complete);
        return (try self.holder.inbox.take()).?.frame.ticket;
    }

    fn accept(self: *Link, ticket: frames.Ticket) !bool {
        const result = try self.pull.accept(&self.holder.inbox, ticket);
        const receipt = result.receipt orelse return error.ExpectedReceipt;
        defer receipt.deinit(a);
        return receipt.replayed;
    }
};

fn loseReply(_: *anyopaque, step: slots.Step) !void {
    if (step == .directory_sync) return error.Injected;
}

test "RLO1 transfer verifies an interrupted peer copy before completion and resumes only missing parts" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "author", config, &.{});
    try tx.create(a, io, tmp.dir, "holder", config, &.{small_seed});
    var author = try tx.open(a, io, tmp.dir, "author", config);
    defer author.close();
    var permissions: Permissions = .{ .ref = try publish(&author, 2 * size + 27) };
    const owner = permissions.owner(&author);
    var link: Link = undefined;
    {
        var holder = try tx.open(a, io, tmp.dir, "holder", config);
        defer holder.close();
        const dest = permissions.destination(&holder);
        try link.open(1);
        defer link.close();
        const inbox = &link.holder.inbox;
        (try dest.begin(inbox, 1, 1)).deinit(a);
        try link.prepare(dest, owner, 1, 2, 1);
        try e.expect(!try link.accept(try link.deliver()));
        try e.expectError(error.IncompleteUpload, dest.finish(inbox, 3));
        try link.prepare(dest, owner, 0, 3, 3);
        const first = (try link.reply.next(&link.author.inbox, &link.frame, 34)).?;
        try e.expect(!try link.holder.receive(first));
        try e.expect((try inbox.take()) == null);
        permissions.deny = .send;
        try e.expectError(error.AccessDenied, link.reply.next(&link.author.inbox, &link.frame, 34));
        permissions.deny = null;
        try e.expect((try holder.pin(access, dest.upload.spec.result_pin)) == null);
    }
    {
        var holder = try tx.open(a, io, tmp.dir, "holder", config);
        defer holder.close();
        const dest = permissions.destination(&holder);
        try link.open(2);
        defer link.close();
        const inbox = &link.holder.inbox;
        var ranges: [2]up.Interval = undefined;
        const page = try dest.missing(inbox, null, &ranges, 128, 10);
        try e.expectEqualSlices(up.Interval, &.{ .{ .first = 0, .end = 1 }, .{ .first = 2, .end = 3 } }, page.intervals);
        for (page.intervals, 0..) |range, i| {
            try link.prepare(dest, owner, range.first, 3 + i, 1 + 2 * i);
            try e.expect(!try link.accept(try link.deliver()));
        }
        const sent = (try link.author.inbox.usage(stream)).send;
        const received = (try inbox.usage(stream)).receive;
        try e.expectEqual(sent.used, received.used);
        try e.expectEqual(4, sent.used.visits);
        permissions.deny = .complete;
        try e.expectError(error.AccessDenied, dest.finish(inbox, 5));
        permissions.deny = null;
        try e.expectError(error.RootMismatch, dest.upload.finishExpected(dest.upload.spec.source, 5, arena.blake3Multihash("other")));
        try e.expect((try holder.pin(access, dest.upload.spec.result_pin)) == null);
        holder.hook = .{ .context = &link, .visit = loseReply };
        try e.expectError(error.OutcomeUnknown, dest.finish(inbox, 5));
    }
    {
        var holder = try tx.open(a, io, tmp.dir, "holder", config);
        defer holder.close();
        const dest = permissions.destination(&holder);
        try link.open(3);
        defer link.close();
        const inbox = &link.holder.inbox;
        const complete = try dest.finish(inbox, 5);
        defer complete.receipt.deinit(a);
        try e.expect(complete.receipt.replayed);
        try e.expectEqual(permissions.ref.root, complete.root);
        const pin = (try holder.pin(access, dest.upload.spec.result_pin)).?;
        var verifier: Link = undefined;
        try verifier.openConfirmation(4);
        defer verifier.close();
        _ = try verifier.probe(&permissions, config.epoch);
        var walk = try verifier.response(dest, confirmation_credit);
        try e.expect(try walk.next(&verifier.holder.inbox) == null);
        var release = pin;
        release.op = .release;
        (try holder.commit(access, .{ .scope = scope, .epoch = config.epoch, .client = access.client, .serial = 6, .pins = &.{release}, .reply = pin.root })).deinit(a);
        try e.expectError(error.MissingPin, dest.finish(inbox, 5));
        try e.expectError(error.MissingPin, walk.next(&verifier.holder.inbox));
    }
}

test "RLO1 transfer authenticates every page, leaf, generation and lane before recording coverage" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "author", config, &.{});
    try tx.create(a, io, tmp.dir, "holder", config, &.{small_seed});
    var author = try tx.open(a, io, tmp.dir, "author", config);
    defer author.close();
    var holder = try tx.open(a, io, tmp.dir, "holder", config);
    defer holder.close();
    var p: Permissions = .{ .ref = try publish(&author, size * 128 + 37) };
    const owner = p.owner(&author);
    const dest = p.destination(&holder);
    var link: Link = undefined;
    const Fault = enum { root, interior, unrelated, payload, generation, revoked, no_pin };
    for (std.enums.values(Fault), 1..) |fault, life| {
        try link.open(@intCast(life));
        defer link.close();
        const inbox = &link.holder.inbox;
        var ranges: [2]up.Interval = undefined;
        if (life == 1) {
            (try dest.begin(inbox, 1, 1)).deinit(a);
            var low = budget;
            low.visits -= 1;
            try e.expectError(error.CallerCreditExceeded, dest.start(inbox, 0, 2, 1, stream, low));
            low = budget;
            low.decoded = size;
            try e.expectError(error.CallerCreditExceeded, dest.start(inbox, 0, 2, 1, stream, low));
        }
        const before = try dest.missing(inbox, null, &ranges, 128, 200);
        try e.expectEqualSlices(up.Interval, &.{.{ .first = 0, .end = 129 }}, before.intervals);
        if (fault == .no_pin) {
            var bad = owner;
            bad.pin_id = @splat(22);
            try e.expectError(error.MissingPin, link.prepare(dest, bad, 0, 2, 1));
            continue;
        }
        try link.prepare(dest, owner, 0, 2, 1);
        // Keep the proof syntactically valid, including the substituted leaf.
        var scratch: [wire.max_pages][]const u8 = undefined;
        const part = try wire.Part.decode(link.reply.body, &scratch);
        try e.expectEqual(2, part.pages.len);
        const root_start = @intFromPtr(part.pages[0].ptr) - @intFromPtr(&link.body);
        const inner_start = @intFromPtr(part.pages[1].ptr) - @intFromPtr(&link.body);
        const payload_start = @intFromPtr(part.payload.ptr) - @intFromPtr(&link.body);
        switch (fault) {
            .root => link.body[root_start + media.header_bytes + 2] ^= 1,
            .interior => link.body[inner_start + media.header_bytes + 34 + 2] ^= 1,
            .payload => link.body[payload_start] ^= 1,
            .generation => {
                var other = part;
                other.ref.generation += 1;
                var copy: [12 << 10]u8 = undefined;
                const changed = try other.encode(&copy);
                @memcpy(link.body[0..changed.len], changed);
            },
            .unrelated => {
                link.body[payload_start] ^= 1;
                const replacement = arena.blake3Multihash(part.payload);
                @memcpy(link.body[inner_start + media.header_bytes ..][0..34], &replacement);
                var other = part;
                other.address = replacement;
                var copy: [12 << 10]u8 = undefined;
                const changed = try other.encode(&copy);
                @memcpy(link.body[0..changed.len], changed);
            },
            .revoked => p.deny = .fetch,
            .no_pin => unreachable,
        }
        const ticket = try link.deliver();
        const failure: anyerror = switch (fault) {
            .generation => error.TransferMismatch,
            .revoked => error.AccessDenied,
            else => error.AddressMismatch,
        };
        try e.expectError(failure, link.accept(ticket));
        p.deny = null;
        try e.expect(inbox.closed);
    }
    try link.open(30);
    defer link.close();
    try link.prepare(dest, owner, 128, 2, 1);
    try e.expect(!try link.accept(try link.deliver()));
    try link.prepare(dest, owner, 128, 2, 3);
    try e.expect(try link.accept(try link.deliver()));
    var storage: [2]up.Interval = undefined;
    const page = try dest.missing(&link.holder.inbox, null, &storage, 128, 200);
    try e.expectEqualSlices(up.Interval, &.{.{ .first = 0, .end = 128 }}, page.intervals);
    try e.expectError(error.IncompleteUpload, dest.finish(&link.holder.inbox, 3));
}

test "RLO1 transfer refuses a stale completion receipt after a committed part disappears" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "author", config, &.{});
    try tx.create(a, io, tmp.dir, "holder", config, &.{small_seed});
    var author = try tx.open(a, io, tmp.dir, "author", config);
    defer author.close();
    var holder = try tx.open(a, io, tmp.dir, "holder", config);
    defer holder.close();
    var p: Permissions = .{ .ref = try publish(&author, 41) };
    const dest = p.destination(&holder);
    var link: Link = undefined;
    try link.open(1);
    defer link.close();
    const inbox = &link.holder.inbox;
    (try dest.begin(inbox, 1, 1)).deinit(a);
    try link.prepare(dest, p.owner(&author), 0, 2, 1);
    var scratch: [wire.max_pages][]const u8 = undefined;
    const part = try wire.Part.decode(link.reply.body, &scratch);
    try e.expect(!try link.accept(try link.deliver()));
    (try dest.finish(inbox, 3)).receipt.deinit(a);
    const name = arena.hexName(part.address);
    try holder.directory.data.dir.deleteFile(io, name[4..6].* ++ "/" ++ name);
    try e.expectError(error.Corrupt, dest.finish(inbox, 3));
    try e.expectError(error.OutcomeUnknown, holder.pin(access, dest.upload.spec.result_pin));
}

test "RLO1 transfer refuses scoped destinations and decoded Want and Part for another domain" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "author", config, &.{});
    try tx.create(a, io, tmp.dir, "holder", config, &.{small_seed});
    var author = try tx.open(a, io, tmp.dir, "author", config);
    defer author.close();
    var holder = try tx.open(a, io, tmp.dir, "holder", config);
    defer holder.close();
    const ref = try publish(&author, size + 13);
    var permissions: Permissions = .{ .ref = ref };
    const owner = permissions.owner(&author);
    const dest = permissions.destination(&holder);
    var foreign = scope;
    foreign.domain_id[0] ^= 1;

    {
        var side: Side = undefined;
        try side.openScoped(1, .initiator, foreign);
        defer side.inbox.disconnect();
        try e.expectError(error.WrongScope, dest.begin(&side.inbox, 1, 1));
    }
    {
        var link: Link = undefined;
        try link.holder.open(2, .initiator);
        errdefer link.holder.inbox.disconnect();
        try link.author.openScoped(2, .responder, foreign);
        defer link.close();
        // Begin at the legitimate local destination. The encoded Want sent
        // by prepare still names that legitimate reference, foreign on the
        // scoped author carrier.
        (try dest.begin(&link.holder.inbox, 1, 1)).deinit(a);
        try e.expectError(error.WrongScope, link.prepare(dest, owner, 0, 2, 1));
        try e.expect(link.author.inbox.closed);
    }
    {
        var link: Link = undefined;
        try link.holder.openScoped(3, .initiator, scope);
        errdefer link.holder.inbox.disconnect();
        try link.author.open(3, .responder);
        defer link.close();
        try link.prepare(dest, owner, 0, 2, 1);
        var pages: [wire.max_pages][]const u8 = undefined;
        var part = try wire.Part.decode(link.reply.body, &pages);
        var altered: [12 << 10]u8 = undefined;
        part.ref.scope = foreign;
        link.reply.body = try part.encode(&altered);
        const ticket = try link.deliver();
        try e.expectError(error.WrongScope, link.accept(ticket));
        try e.expect(link.holder.inbox.closed);
        var intervals: [1]up.Interval = undefined;
        const remaining = try dest.upload.missing(transfer.source(ref), null, &intervals, 80, 2);
        try e.expectEqualSlices(up.Interval, &.{.{ .first = 0, .end = 2 }}, remaining.intervals);
    }
}

test "RLO1 transfer large fixture carries an eight MiB part and partial tail" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "author", config, &.{});
    try tx.create(a, io, tmp.dir, "holder", config, &.{seed});
    var author = try tx.open(a, io, tmp.dir, "author", config);
    defer author.close();
    var holder = try tx.open(a, io, tmp.dir, "holder", config);
    defer holder.close();

    const scratch = try a.alloc(u8, large_budget.decoded);
    defer a.free(scratch);
    const length = frames.max_part_data + 27;
    var p: Permissions = .{ .ref = try publishWithBuffer(&author, length, scratch[0..frames.max_part_data]) };
    const owner = p.owner(&author);
    const dest = p.destination(&holder);
    var link: Link = undefined;
    {
        try link.holder.openLarge(101, .initiator);
        errdefer link.holder.inbox.disconnect();
        try link.author.openLarge(101, .responder);
    }
    defer link.close();
    const inbox = &link.holder.inbox;
    const limits = inbox.receiver.limits;
    try e.expectEqual(16_350, limits.outer_payload);
    try e.expectEqual(16 << 20, limits.in_flight_decoded);
    try e.expectEqual(large_budget.decoded, limits.part_body);
    try e.expectEqual(large_credit, (try inbox.usage(stream)).receive.ceiling);

    var frame_buffer: [frames.max_outer_payload]u8 = undefined;
    (try dest.begin(inbox, 1, 1)).deinit(a);
    try link.prepareWithBuffers(dest, owner, 0, 2, 1, large_budget, scratch, &frame_buffer);
    try e.expect(!try link.accept(try link.deliverWithBuffer(&frame_buffer)));
    try link.prepareWithBuffers(dest, owner, 1, 3, 3, large_budget, scratch, &frame_buffer);
    try e.expect(!try link.accept(try link.deliverWithBuffer(&frame_buffer)));
    const finished = try dest.finish(inbox, 4);
    defer finished.receipt.deinit(a);
    try e.expectEqual(p.ref.root, finished.root);
    const pin = (try holder.pin(access, dest.upload.spec.result_pin)) orelse return error.ExpectedPin;
    try e.expectEqual(p.ref.root, pin.root);
    const sent = (try link.author.inbox.usage(stream)).send;
    const received = (try inbox.usage(stream)).receive;
    try e.expectEqual(sent.used, received.used);
    try e.expect(received.used.decoded > length);
}

test "RLO1 transfer large fixture gives fresh stream lives and capacity for 513 sequential Wants" {
    var side: Side = undefined;
    try side.openLarge(254, .initiator);
    const first = side.inbox.receiver.life;
    side.inbox.disconnect();
    try side.openLarge(255, .initiator);
    defer side.inbox.disconnect();
    try e.expect(!std.meta.eql(first, side.inbox.receiver.life));

    const usage = try side.inbox.usage(stream);
    // Each worst-case Want can use its complete advertised budget.
    inline for (.{ "wire", "decoded", "visits" }) |field| {
        try e.expect(@field(usage.send.ceiling, field) >= 513 * @field(large_budget, field));
        try e.expect(@field(usage.receive.ceiling, field) >= 513 * @field(large_budget, field));
    }
}

test "RLO1 transfer completion probe requires negotiated support and a published upload even for an empty root" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "author", config, &.{});
    try tx.create(a, io, tmp.dir, "holder", config, &.{small_seed});
    var author = try tx.open(a, io, tmp.dir, "author", config);
    defer author.close();
    var holder = try tx.open(a, io, tmp.dir, "holder", config);
    defer holder.close();
    var p: Permissions = .{ .ref = try publish(&author, 0) };
    const dest = p.destination(&holder);
    var link: Link = undefined;
    {
        try link.open(1);
        defer link.close();
        try e.expectError(error.FeatureUnsupported, link.probe(&p, config.epoch));
        (try dest.begin(&link.holder.inbox, 1, 1)).deinit(a);
    }
    {
        try link.openConfirmation(2);
        defer link.close();
        _ = try link.probe(&p, config.epoch);
        try e.expectError(error.IncompleteUpload, link.response(dest, confirmation_credit));
        try e.expectEqual(1, holder.head.generation);
    }
    {
        try link.openConfirmation(3);
        defer link.close();
        (try dest.finish(&link.holder.inbox, 2)).receipt.deinit(a);
        const request = try link.probe(&p, config.epoch);
        var cursor = try link.response(dest, confirmation_credit);
        const response = (try cursor.next(&link.holder.inbox)).?;
        try e.expect(try link.author.receive(response));
        const active = (try link.author.inbox.take()).?;
        const observed = try request.accept(&link.author.inbox, active.frame.ticket);
        try e.expectEqualDeep(p.ref, observed.ref);
        try e.expectEqual(2, holder.head.generation);
        try e.expectError(error.RequestInactive, cursor.next(&link.holder.inbox));
    }
}

test "RLO1 transfer completion acknowledgment is a fresh bounded walk tied to this life and exact descriptor" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    try tx.create(a, io, tmp.dir, "author", config, &.{});
    try tx.create(a, io, tmp.dir, "holder", config, &.{small_seed});
    var author = try tx.open(a, io, tmp.dir, "author", config);
    defer author.close();
    var p: Permissions = .{ .ref = try publish(&author, size + 17) };
    var link: Link = undefined;
    var tail: t.Hash = undefined;
    {
        var holder = try tx.open(a, io, tmp.dir, "holder", config);
        defer holder.close();
        const dest = p.destination(&holder);
        try link.open(1);
        defer link.close();
        (try dest.begin(&link.holder.inbox, 1, 1)).deinit(a);
        for (0..2) |i| {
            try link.prepare(dest, p.owner(&author), i, i + 2, i * 2 + 1);
            var scratch: [wire.max_pages][]const u8 = undefined;
            tail = (try wire.Part.decode(link.reply.body, &scratch)).address;
            try e.expect(!try link.accept(try link.deliver()));
        }
        (try dest.finish(&link.holder.inbox, 4)).receipt.deinit(a);
    }
    var holder = try tx.open(a, io, tmp.dir, "holder", config);
    defer holder.close();
    const dest = p.destination(&holder);
    const faults = enum { success, previous_life, wrong_epoch, descriptor, too_small, short_bytes, short_wire, short_output, cancel, deny, unrelated, gap, binding, missing };
    var earlier: [frames.header_size + wire.Complete.size]u8 = undefined;
    for (std.enums.values(faults), 2..) |fault, life| {
        try link.openConfirmation(@intCast(life));
        defer link.close();
        const request = try link.probe(&p, if (fault == .wrong_epoch) config.epoch + 1 else config.epoch);
        if (fault == .wrong_epoch) {
            try e.expectError(error.TransferMismatch, link.response(dest, confirmation_credit));
            continue;
        }
        if (fault == .descriptor) {
            var changed = dest;
            changed.upload.spec.result_pin[0] ^= 1;
            try e.expectError(error.SourceChanged, link.response(changed, confirmation_credit));
            continue;
        }
        if (fault == .previous_life) {
            try e.expect(try link.author.receive(&earlier));
            const active = (try link.author.inbox.take()).?;
            try e.expectError(error.TransferMismatch, request.accept(&link.author.inbox, active.frame.ticket));
            continue;
        }
        if (fault == .short_output) {
            const message = (try link.holder.inbox.take()).?;
            try e.expectError(error.NoSpaceLeft, transfer.ConfirmationReply.prepare(&link.holder.inbox, message.frame.ticket, dest, confirmation_credit, link.frame[0 .. earlier.len - 1], 34));
            continue;
        }
        if (fault == .too_small or fault == .short_bytes or fault == .short_wire) {
            var small = try transfer.confirmationCost(p.ref);
            small.wire = earlier.len + 34;
            switch (fault) {
                .too_small => small.visits -= 1,
                .short_bytes => small.decoded -= 1,
                .short_wire => small.wire -= 1,
                else => unreachable,
            }
            try e.expectError(error.CallerCreditExceeded, link.response(dest, small));
            continue;
        }
        var cursor = try link.response(dest, confirmation_credit);
        const charged = (try link.holder.inbox.usage(stream)).send.used;
        var reservation = try transfer.confirmationCost(p.ref);
        reservation.wire = earlier.len + 34;
        try e.expectEqual(reservation, charged);
        const out = &link.frame;
        try e.expect(try cursor.next(&link.holder.inbox) == null);
        try e.expectEqual(size, cursor.offset);
        if (fault == .cancel) {
            try link.holder.inbox.cancel(.{ .request_id = request.request.id, .last_boundary = 0 });
            try e.expectError(error.RequestInactive, cursor.next(&link.holder.inbox));
            continue;
        }
        if (fault == .deny) {
            p.deny = .report;
            defer p.deny = null;
            try e.expectError(error.AccessDenied, cursor.next(&link.holder.inbox));
            continue;
        }
        if (fault == .missing) {
            const name = arena.hexName(tail);
            try holder.directory.data.dir.deleteFile(io, name[4..6].* ++ "/" ++ name);
            try e.expectError(error.Corrupt, cursor.next(&link.holder.inbox));
            try e.expectError(error.OutcomeUnknown, holder.pin(access, dest.upload.spec.result_pin));
            continue;
        }
        const frame = (try cursor.next(&link.holder.inbox)).?;
        if (fault == .success) @memcpy(&earlier, frame);
        const body = out[frames.header_size..frame.len];
        var proof = try wire.Complete.decode(body);
        switch (fault) {
            .binding => proof.binding[0] ^= 1,
            .unrelated => proof.ref.root[3] ^= 1,
            .gap => body[body.len - 41] ^= 1,
            else => {},
        }
        if (fault != .gap) @memcpy(body, &try proof.encode());
        try e.expect(try link.author.receive(frame));
        const active = (try link.author.inbox.take()).?;
        const accepted = request.accept(&link.author.inbox, active.frame.ticket);
        switch (fault) {
            .success => try e.expectEqualDeep(p.ref, (try accepted).ref),
            .gap => try e.expectError(error.Malformed, accepted),
            .binding, .unrelated => try e.expectError(error.TransferMismatch, accepted),
            else => unreachable,
        }
    }
}
