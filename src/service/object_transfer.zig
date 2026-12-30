//! RU-10 direct RLO1 pull. One Want grants one complete part with a proof.
//! A trusted registrar serializes policy, pin changes and each operation.
//! No caller-supplied path, object address or remote completion claim is
//! sufficient evidence. Only a verified local Finish can attest a copy.
const std = @import("std");
const tx = @import("../storage/transaction_commit.zig");
const arena = @import("../storage/arena.zig");
const upload = @import("../storage/large_upload.zig");
const media = @import("../storage/large_object.zig");
const tree = @import("../storage/transaction_tree.zig");
const peer = @import("peer_session.zig");
const frames = @import("peer_frames.zig");
const Inbox = @import("peer_inbox.zig").Inbox;
pub const wire = @import("peer_objects.zig");
const Ref = wire.Ref;
const Hash = tx.types.Hash;

pub const Action = enum { fetch, send, complete, confirm, report };

/// Check generation, scope, enrolled devices, class and policy at both ends.
/// Complete with no index requires authority for the full representation.
/// Keep this callback local, nonblocking and independent of wire claims.
pub const Authority = struct {
    context: *anyopaque,
    allow: *const fn (*anyopaque, peer.AuthenticatedChannel, Action, Ref, ?u64) bool,

    fn check(self: Authority, inbox: *Inbox, action: Action, ref: Ref, index: ?u64) !void {
        if (inbox.closed) return error.InboxClosed;
        try ref.validate();
        try inbox.session.authorizeKind(inbox.handle, @intFromEnum(frames.Kind.want));
        const agreement = inbox.session.agreement orelse return error.PolicyRequired;
        if (agreement.objects & peer.rlo1 == 0) return error.NoObjectTypes;
        const channel = inbox.session.channel orelse return error.WrongIdentity;
        if (channel.scope != null) try inbox.session.authorizeScope(inbox.handle, ref.scope);
        if (!std.meta.eql(ref.scope.store_id, channel.store)) return error.WrongIdentity;
        if (!self.allow(self.context, channel, action, ref, index)) return error.AccessDenied;
    }
};

pub fn source(ref: Ref) upload.Source {
    return .{ .identity = ref.identity(), .revision = ref.generation };
}

fn requirePin(store: *tx.Store, access: tx.Access, pin_id: tx.types.Id, ref: Ref) !void {
    if (!access.scope.eql(ref.scope)) return error.AccessDenied;
    const pin = (try store.pin(access, pin_id)) orelse return error.MissingPin;
    if (pin.op != .acquire or pin.kind != .rlo1 or !std.meta.eql(pin.owner, access.client) or
        !std.meta.eql(pin.root, ref.root)) return error.MissingPin;
}

const Step = struct {
    address: Hash,
    offset: u64,
    length: u64,
    expected: media.Header,

    fn first(ref: Ref, index: u64) !Step {
        try ref.validate();
        if (ref.length == 0 or index > (ref.length - 1) / ref.part_size) return error.InvalidPart;
        return .{
            .address = ref.root,
            .length = ref.length,
            .offset = index * ref.part_size,
            .expected = .{ .length = ref.length, .part_size = ref.part_size, .level = try media.rootLevel(ref.part_size, ref.length) },
        };
    }

    fn visits(self: Step) u64 {
        return @as(u64, self.expected.level) + 2;
    }

    /// Derive the next address from authenticated parent bytes, never from
    /// the advertised child address. Offset is relative to that parent.
    fn consume(self: *Step, page_bytes: []const u8, root: bool) !void {
        if (!std.meta.eql(self.address, arena.blake3Multihash(page_bytes))) return error.AddressMismatch;
        const page = try media.decode(page_bytes, if (root) null else self.expected);
        if (!std.meta.eql(page.header, self.expected) or self.offset >= self.length) return error.InvalidPage;
        const slot = self.offset / page.child_span;
        if (slot >= page.children.len) return error.InvalidPage;
        self.address = page.children[@intCast(slot)];
        self.length = @min(page.child_span, self.length - slot * page.child_span);
        self.offset %= page.child_span;
        self.expected.length = self.length;
        if (self.expected.level > 0) self.expected.level -= 1;
    }
};

fn verify(ref: Ref, index: u64, part: wire.Part) !Hash {
    if (part.index != index or !std.meta.eql(ref, part.ref)) return error.TransferMismatch;
    var step = try Step.first(ref, index);
    if (part.pages.len + 1 != step.visits()) return error.InvalidPage;
    for (part.pages, 0..) |raw, i| try step.consume(raw, i == 0);
    if (step.offset != 0 or step.length != part.payload.len or !std.meta.eql(step.address, part.address) or
        !std.meta.eql(arena.blake3Multihash(part.payload), step.address)) return error.AddressMismatch;
    return step.address;
}

pub const Destination = struct {
    ref: Ref,
    upload: upload.Upload,
    authority: Authority,

    fn check(self: Destination, inbox: *Inbox, action: Action, index: ?u64) !void {
        try self.authority.check(inbox, action, self.ref, index);
        const spec = self.upload.spec;
        if (!self.upload.access.scope.eql(self.ref.scope) or !std.meta.eql(spec.source, source(self.ref)) or
            spec.class != self.ref.class or spec.length != self.ref.length or
            spec.part_size != self.ref.part_size or !std.meta.eql(spec.raw_blake3, self.ref.raw_blake3))
            return error.SourceChanged;
    }

    /// Use the saved Begin serial on recovery. A changed reference requires
    /// a fresh upload ID. The host owns the durable staging and reply budget.
    pub fn begin(self: Destination, inbox: *Inbox, serial: u64, generation: u64) !tx.Result {
        try self.check(inbox, .fetch, null);
        return self.upload.begin(source(self.ref), serial, generation);
    }

    /// Only the first missing interval is needed. A fully covered page can
    /// still have a continuation. Restart at null after filling an interval.
    pub fn missing(self: Destination, inbox: *Inbox, after: ?upload.Cursor, storage: []upload.Interval, bytes: u32, visits: u32) !upload.Page {
        try self.check(inbox, .fetch, null);
        return self.upload.missing(source(self.ref), after, storage, bytes, visits);
    }

    /// The caller holds the saved operation identity, separate from the
    /// ephemeral request ID. Select an index from a fresh Missing traversal.
    pub fn start(self: Destination, inbox: *Inbox, index: u64, serial: u64, id: u64, stream: u64, budget: frames.Cost) !Pull {
        try self.check(inbox, .fetch, index);
        const step = try Step.first(self.ref, index);
        if (serial == 0 or budget.visits < step.visits() or budget.decoded > inbox.receiver.limits.part_body or
            budget.decoded < bodySize(step) or bodySize(step) > inbox.receiver.limits.in_flight_decoded or budget.wire == 0)
            return error.CallerCreditExceeded;
        const want: wire.Want = .{ .ref = self.ref, .index = index, .visits = budget.visits, .bytes = budget.decoded };
        var scratch: [256]u8 = undefined;
        _ = try want.encode(&scratch);
        return .{ .destination = self, .serial = serial, .want = want, .request = try inbox.startLocal(.want, id, stream, budget, null), .stream = stream };
    }

    /// This local result permits reporting completion of this generation.
    /// A replay after a pin was released must not renew a custody claim.
    pub fn finish(self: Destination, inbox: *Inbox, serial: u64) !upload.Completion {
        try self.check(inbox, .complete, null);
        const result = try self.upload.finishExpected(source(self.ref), serial, self.ref.root);
        errdefer result.receipt.deinit(self.upload.store.a);
        try requirePin(self.upload.store, self.upload.access, self.upload.spec.result_pin, self.ref);
        // A replay receipt proves a past commit. Confirm that its pinned
        // closure is still readable before repeating a completion claim.
        if (result.receipt.replayed) {
            const object = try self.upload.store.verifyPinnedObject(self.upload.access, self.upload.spec.result_pin);
            if (self.ref.length != object.length or !std.meta.eql(object.root, self.ref.root) or
                !std.meta.eql(object.raw_blake3, self.ref.raw_blake3)) return error.ContentMismatch;
        }
        try self.check(inbox, .complete, null);
        return result;
    }
};

pub const Pull = struct {
    destination: Destination,
    serial: u64,
    want: wire.Want,
    request: peer.Request,
    stream: u64,

    /// The leased reassembly is the sole source of accepted bytes. An
    /// interrupted fragment cannot set coverage or acknowledge a full root.
    pub fn accept(self: Pull, inbox: *Inbox, ticket: frames.Ticket) !upload.Part {
        const message = inbox.handed orelse return error.StaleTicket;
        if (!std.meta.eql(message.frame.ticket, ticket)) return error.StaleTicket;
        if (!std.meta.eql(self.request.session, inbox.handle)) return error.StaleSession;
        errdefer inbox.disconnect();
        const active = message.request orelse return error.TransferMismatch;
        if (!std.meta.eql(active, self.request) or message.origin != .local or
            message.frame.kind != .part or message.frame.request_id != self.request.id or
            message.frame.stream_id != self.stream) return error.TransferMismatch;
        const bytes = message.frame.body orelse return error.TransferMismatch;
        const dest = self.destination;
        const index = self.want.index;
        try dest.check(inbox, .fetch, index);
        const step = try Step.first(dest.ref, index);
        if (bytes.len > self.want.bytes or step.visits() > self.want.visits) return error.CallerCreditExceeded;
        try inbox.chargeWork(ticket, 0, step.visits());
        var pages: [wire.max_pages][]const u8 = undefined;
        const part = try wire.Part.decode(bytes, &pages);
        if (inbox.session.channel.?.scope != null) try inbox.session.authorizeScope(inbox.handle, part.ref.scope);
        const address = try verify(dest.ref, index, part);
        try inbox.session.checkRequest(active);
        try dest.check(inbox, .fetch, index);
        const result = try dest.upload.writePart(source(dest.ref), self.serial, index, address, part.payload);
        errdefer if (result.receipt) |receipt| receipt.deinit(dest.upload.store.a);
        inbox.release(ticket, true) catch return error.OutcomeUnknown;
        return result;
    }
};

/// Exact uncompressed size before touching storage. Each proof page has a
/// one-byte path digit and a two-byte size in addition to its RLO1 bytes.
fn bodySize(initial: Step) usize {
    var step = initial;
    var n: usize = wire.part_fixed_bytes;
    while (true) {
        const shift: u6 = @intCast(@as(u16, step.expected.level) * std.math.log2_int(u16, media.fanout));
        const span = @as(u64, step.expected.part_size) << shift;
        const count = 1 + (step.length - 1) / span;
        n += 3 + media.header_bytes + @as(usize, @intCast(count)) * @sizeOf(Hash);
        const slot = step.offset / span;
        step.length = @min(span, step.length - slot * span);
        step.offset %= span;
        if (step.expected.level == 0) return n + @as(usize, @intCast(step.length));
        step.expected.level -= 1;
    }
}

pub const Owner = struct {
    store: *tx.Store,
    access: tx.Access,
    pin_id: tx.types.Id,
    ref: Ref,
    authority: Authority,

    fn check(self: Owner, inbox: *Inbox, index: u64) !void {
        try self.authority.check(inbox, .send, self.ref, index);
        try requirePin(self.store, self.access, self.pin_id, self.ref);
    }

    fn build(self: Owner, inbox: *Inbox, want: wire.Want, out: []u8) ![]const u8 {
        var step = try Step.first(self.ref, want.index);
        var reader = try self.store.retainRangeReader(self.access);
        defer reader.release();
        var native = media.ArenaSource.init(self.store.a, reader.source);
        const src = native.source();
        var page_buf: [wire.max_pages][media.max_page_bytes]u8 = undefined;
        var pages: [wire.max_pages][]const u8 = undefined;
        const count: usize = @as(usize, step.expected.level) + 1;
        for (0..count) |i| {
            try self.check(inbox, want.index);
            const n = try src.readFn(src.context, step.address, &page_buf[i]);
            pages[i] = page_buf[i][0..n];
            try step.consume(pages[i], i == 0);
        }
        try self.check(inbox, want.index);
        var bounded = reader.source;
        // A transaction store admits loose objects only. Never fall back
        // to an unbounded packed-object read under this profile.
        bounded.packs = null;
        bounded.options.max_blob_bytes = @min(bounded.options.max_blob_bytes, step.length);
        const payload = try bounded.get(self.store.a, step.address, null);
        defer self.store.a.free(payload);
        if (payload.len != step.length or !std.meta.eql(arena.blake3Multihash(payload), step.address)) return error.AddressMismatch;
        const part: wire.Part = .{ .ref = self.ref, .index = want.index, .payload = payload, .address = step.address, .pages = pages[0..count] };
        return part.encode(out);
    }
};

/// The body borrows trusted immutable caller scratch. Keep the owner,
/// source pin and session live. Send one fragment per call, interleaving
/// control turns. A lost send abandons the current session without refunds.
pub const Reply = struct {
    owner: Owner,
    request: peer.Request,
    index: u64,
    stream: u64,
    body: []const u8,
    offset: u32 = 0,

    pub fn prepare(inbox: *Inbox, ticket: frames.Ticket, owner: Owner, out: []u8) !Reply {
        const message = inbox.handed orelse return error.StaleTicket;
        if (!std.meta.eql(message.frame.ticket, ticket)) return error.StaleTicket;
        errdefer inbox.disconnect();
        const active = message.request orelse return error.TransferMismatch;
        if (message.origin != .remote or message.frame.kind != .want or
            message.frame.request_id != active.id) return error.TransferMismatch;
        const want = try wire.Want.decode(message.frame.body orelse return error.TransferMismatch);
        if (inbox.session.channel.?.scope != null) {
            try inbox.session.authorizeScope(inbox.handle, want.ref.scope);
            if (!want.ref.scope.eql(owner.ref.scope))
                try inbox.session.authorizeScope(inbox.handle, owner.ref.scope);
        }
        if (!std.meta.eql(want.ref, owner.ref)) return error.TransferMismatch;
        const step = try Step.first(owner.ref, want.index);
        const size = bodySize(step);
        if (want.visits < step.visits() or want.bytes < size or size > inbox.receiver.limits.part_body or
            size > inbox.receiver.limits.in_flight_decoded) return error.CallerCreditExceeded;
        if (size > out.len) return error.BufferTooSmall;
        const stream = message.frame.stream_id;
        try inbox.session.checkRequest(active);
        try owner.check(inbox, want.index);
        // Prepay the entire decoded body, including proof bytes, before I/O.
        try inbox.chargeSend(stream, .{ .visits = step.visits(), .decoded = size });
        const body = try owner.build(inbox, want, out[0..size]);
        if (body.len != size) return error.TransferMismatch;
        try inbox.release(ticket, true);
        return .{ .owner = owner, .request = active, .stream = stream, .index = want.index, .body = body };
    }

    pub fn next(self: *Reply, inbox: *Inbox, out: []u8, overhead: u32) !?[]const u8 {
        if (self.offset == self.body.len) return null;
        if (!std.meta.eql(self.request.session, inbox.handle)) return error.StaleSession;
        if (inbox.closed) return error.InboxClosed;
        const limits = inbox.receiver.limits;
        const cap = @min(out.len, limits.outer_payload);
        if (cap <= frames.header_size) return error.NoSpaceLeft;
        const n: u32 = @intCast(@min(self.body.len - self.offset, cap - frames.header_size));
        try inbox.session.checkRequest(self.request);
        try self.owner.check(inbox, self.index);
        try inbox.chargeSend(self.stream, .{ .wire = @as(u64, n) + frames.header_size + overhead });
        const frame = try frames.encode(out, .{
            .header = .{ .version = inbox.receiver.version, .kind = .part, .request_id = self.request.id, .stream_id = self.stream, .total = @intCast(self.body.len), .offset = self.offset, .length = n },
            .bytes = self.body[self.offset..][0..n],
        }, inbox.receiver.version, limits);
        self.offset += n;
        if (self.offset == self.body.len) try inbox.finishRemote(self.request);
        return frame;
    }
};

/// Reserve a complete verification before touching storage. Each turn
/// checks the pin twice and reads a root header, a path and one leaf.
/// Each publication check includes a key, three verified fact queries
/// (each a frontier and up to three rows), and a result pin. Reserve two
/// extra lookups for the historical generation path. Check both ends of
/// the walk. These are upper bounds on decoded work, not allocations.
pub fn confirmationCost(ref: Ref) !frames.Cost {
    try ref.validate();
    const level = try media.rootLevel(ref.part_size, ref.length);
    const count: u64 = if (ref.length == 0) 1 else 1 + (ref.length - 1) / ref.part_size;
    const lookups = try std.math.add(u64, try std.math.mul(u64, count, 2), 2 * (1 + 3 * 4 + 1 + 2));
    const nodes = try std.math.mul(u64, lookups, tree.max_height);
    const pages = try std.math.mul(u64, count, @as(u64, level) + 2);
    const visits = try std.math.add(u64, nodes, try std.math.add(u64, pages, count + 2));
    const meta = try std.math.mul(u64, nodes, tree.max_node_bytes);
    const manifest = try std.math.mul(u64, pages, media.max_page_bytes);
    const payload = try std.math.add(u64, ref.length, 2 * upload.record_size);
    return .{ .decoded = try std.math.add(u64, payload, try std.math.add(u64, meta, manifest)), .visits = visits };
}

fn canConfirm(inbox: *Inbox) !void {
    const agreement = inbox.session.agreement orelse return error.PolicyRequired;
    if (!agreement.confirm_objects) return error.FeatureUnsupported;
    try inbox.session.authorizeKind(inbox.handle, @intFromEnum(frames.Kind.ack));
    if (agreement.limits.control_body < wire.Complete.size or agreement.limits.outer_payload < frames.header_size + wire.Complete.size) return error.FrameTooLarge;
}

fn controlFrame(inbox: *Inbox, kind: frames.Kind, id: u64, stream: u64, body: []const u8, out: []u8) ![]const u8 {
    return frames.encode(out, .{ .header = .{ .version = inbox.receiver.version, .kind = kind, .request_id = id, .stream_id = stream, .total = @intCast(body.len), .offset = 0, .length = @intCast(body.len) }, .bytes = body }, inbox.receiver.version, inbox.receiver.limits);
}

/// The issuer knows the exact expected object and holder epoch before
/// requesting a status. Only a response to this live request is meaningful.
pub const Confirmation = struct {
    request: peer.Request,
    stream: u64,
    probe: wire.Probe,
    authority: Authority,
    pub const frame_size = frames.header_size + wire.Probe.size;

    pub fn start(inbox: *Inbox, authority: Authority, ref: Ref, epoch: u64, id: u64, stream: u64, reply_wire: u64, out: *[frame_size]u8) !Confirmation {
        try canConfirm(inbox);
        try authority.check(inbox, .confirm, ref, null);
        const cost = try confirmationCost(ref);
        const probe: wire.Probe = .{ .ref = ref, .epoch = epoch, .visits = cost.visits, .bytes = cost.decoded };
        const body = try probe.encode();
        if (reply_wire < frames.header_size + wire.Complete.size) return error.CallerCreditExceeded;
        _ = try controlFrame(inbox, .want, id, stream, &body, out);
        const req = try inbox.startConfirmation(id, stream, .{ .wire = reply_wire, .decoded = wire.Complete.size });
        return .{ .request = req, .stream = stream, .probe = probe, .authority = authority };
    }

    /// A valid answer is an observation by one authenticated peer. It
    /// does not grant custody, storage permission or quorum weight.
    pub fn accept(self: Confirmation, inbox: *Inbox, ticket: frames.Ticket) !wire.Complete {
        const message = inbox.handed orelse return error.StaleTicket;
        if (!std.meta.eql(ticket, message.frame.ticket)) return error.StaleTicket;
        if (!std.meta.eql(self.request.session, inbox.handle)) return error.StaleSession;
        errdefer inbox.disconnect();
        const active = message.request orelse return error.TransferMismatch;
        if (!std.meta.eql(active, self.request) or message.origin != .local or message.frame.kind != .ack or
            message.frame.stream_id != self.stream or message.frame.request_id != active.id) return error.TransferMismatch;
        try canConfirm(inbox);
        try self.authority.check(inbox, .confirm, self.probe.ref, null);
        const proof = try wire.Complete.decode(message.frame.body orelse return error.TransferMismatch);
        if (!std.meta.eql(proof.ref, self.probe.ref) or proof.epoch != self.probe.epoch or
            proof.request != active.id or !std.meta.eql(proof.binding, inbox.handle.binding)) return error.TransferMismatch;
        try inbox.release(ticket, true);
        return proof;
    }
};

/// Fresh, private verification walk. No storage or reply credit is
/// granted by an incoming Probe. Each call checks membership again
/// and reads at most one leaf. Control turns may run between calls.
pub const ConfirmationReply = struct {
    request: peer.Request,
    stream: u64,
    destination: Destination,
    output: []u8,
    offset: u64 = 0,
    stopped: bool = false,

    /// The caller lends a dedicated reply buffer through the last turn.
    pub fn prepare(inbox: *Inbox, ticket: frames.Ticket, dest: Destination, allowance: frames.Cost, output: []u8, overhead: u32) !ConfirmationReply {
        const message = inbox.handed orelse return error.StaleTicket;
        if (!std.meta.eql(message.frame.ticket, ticket)) return error.StaleTicket;
        errdefer inbox.disconnect();
        const active = message.request orelse return error.TransferMismatch;
        if (message.origin != .remote or message.frame.kind != .want or message.frame.request_id != active.id) return error.TransferMismatch;
        try canConfirm(inbox);
        try inbox.session.checkRequest(active);
        const probe = try wire.Probe.decode(message.frame.body orelse return error.TransferMismatch);
        const u = dest.upload;
        if (!std.meta.eql(probe.ref, dest.ref) or probe.epoch != u.access.epoch) return error.TransferMismatch;
        try dest.check(inbox, .report, null);
        if (output.len < frames.header_size + wire.Complete.size) return error.NoSpaceLeft;
        var cost = try confirmationCost(dest.ref);
        cost.wire = @as(u64, overhead) + frames.header_size + wire.Complete.size;
        if (cost.wire > allowance.wire or cost.decoded > probe.bytes or cost.visits > probe.visits or cost.decoded > allowance.decoded or cost.visits > allowance.visits) return error.CallerCreditExceeded;
        const stream_id = message.frame.stream_id;
        try inbox.chargeSend(stream_id, cost);
        try u.requirePublished(source(dest.ref), dest.ref.root);
        try requirePin(u.store, u.access, u.spec.result_pin, dest.ref);
        try inbox.release(ticket, true);
        return .{ .request = active, .stream = stream_id, .destination = dest, .output = output };
    }

    pub fn next(self: *ConfirmationReply, inbox: *Inbox) !?[]const u8 {
        if (self.stopped) return error.RequestInactive;
        if (!std.meta.eql(self.request.session, inbox.handle)) return error.StaleSession;
        errdefer {
            self.stopped = true;
            inbox.disconnect();
        }
        try inbox.session.checkRequest(self.request);
        const dest = self.destination;
        const u = dest.upload;
        try dest.check(inbox, .report, null);
        if (try u.store.verifyPinnedLeaf(u.access, u.spec.result_pin, dest.ref.root, self.offset)) |offset| {
            self.offset = offset;
            return null;
        }
        // The published descriptor binds the logical digest and generation.
        // Releasing this pin permanently retires the ID, so a walk cannot
        // continue on a different acquisition under the same name.
        try u.requirePublished(source(dest.ref), dest.ref.root);
        try requirePin(u.store, u.access, u.spec.result_pin, dest.ref);
        try dest.check(inbox, .report, null);
        const proof: wire.Complete = .{ .ref = dest.ref, .epoch = u.access.epoch, .request = self.request.id, .binding = inbox.handle.binding };
        const body = try proof.encode();
        try inbox.finishRemote(self.request);
        const frame = try controlFrame(inbox, .ack, self.request.id, self.stream, &body, self.output);
        self.stopped = true;
        return frame;
    }
};
