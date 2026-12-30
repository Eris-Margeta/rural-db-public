//! A single live-author Fetch and the transaction that consumes its reply.
//! The serialized host keeps the policy, session and store stable until the
//! call returns. Reconnection reuses the saved cut and serial, never a ticket.
const std = @import("std");
const peer = @import("peer_session.zig");
const frames = @import("peer_frames.zig");
const Inbox = @import("peer_inbox.zig").Inbox;
const wire = @import("peer_records.zig");
const imports = @import("../storage/replica_import.zig");
const receipts = @import("../storage/receipt_log.zig");
const codec = @import("../storage/replica_codec.zig");

pub const Pull = struct {
    importer: imports.Import,
    cut: imports.Cut,
    serial: u64,
    request: peer.Request,
    stream: u64,
    fetch: wire.Fetch,

    fn endpoint(inbox: *Inbox, binding: imports.Binding) !void {
        if (inbox.closed) return error.InboxClosed;
        try inbox.session.authorizeKind(inbox.handle, @intFromEnum(frames.Kind.fetch));
        const carrier = inbox.session.channel orelse return error.WrongIdentity;
        if (carrier.scope != null) try inbox.session.authorizeScope(inbox.handle, binding.scope);
        const policy = inbox.session.policy orelse return error.PolicyRequired;
        if (!binding.author.eql(carrier.remote.device.node) or !binding.local.eql(carrier.local.device.node) or
            !std.meta.eql(binding.scope.store_id, carrier.store) or !std.meta.eql(binding.table, policy.table))
            return error.WrongIdentity;
    }

    /// The caller reserves a stream first, then sends fetch.encode() on this
    /// request ID. Limit fragments by the total wire budget.
    pub fn start(inbox: *Inbox, importer: imports.Import, cut: imports.Cut, serial: u64, id: u64, stream: u64, max_rows: u32, budget: frames.Cost) !Pull {
        try endpoint(inbox, importer.binding);
        try importer.authorizeCut(cut);
        if (serial == 0 or max_rows == 0 or max_rows > wire.max_rows) return error.Malformed;
        if (budget.visits < max_rows + 1 or budget.decoded > inbox.receiver.limits.records_body)
            return error.CallerCreditExceeded;
        if (cut.end.seq >= codec.max_sequence) return error.SequenceExhausted;
        const fetch: wire.Fetch = .{
            .log = .{ .scope = importer.binding.scope, .author = importer.binding.author, .writer_epoch = importer.binding.writer_epoch },
            .next = cut.end.seq + 1,
            .prev = cut.end.hash,
            .max_rows = max_rows,
            .credit = budget.decoded,
        };
        var scratch: [256]u8 = undefined;
        _ = try fetch.encode(&scratch);
        const request = try inbox.startLocal(.fetch, id, stream, budget, null);
        return .{ .importer = importer, .cut = cut, .serial = serial, .request = request, .stream = stream, .fetch = fetch };
    }

    /// Recheck both the live carrier request and the scoped authorization at
    /// the actual commit point. These callbacks must be local and nonblocking.
    const Witness = struct {
        host: imports.Authority,
        inbox: *Inbox,
        request: peer.Request,

        fn current(ctx: *anyopaque, binding: imports.Binding) bool {
            const w: *Witness = @ptrCast(@alignCast(ctx));
            endpoint(w.inbox, binding) catch return false;
            w.inbox.session.checkRequest(w.request) catch return false;
            return w.host.current(w.host.context, binding);
        }
        fn head(ctx: *anyopaque, binding: imports.Binding, proof: *const [codec.head_len]u8) bool {
            const w: *Witness = @ptrCast(@alignCast(ctx));
            return w.host.headCurrent(w.host.context, binding, proof);
        }
    };

    /// Accept only the current immutable handoff identified by its ticket.
    /// A caller cannot replace the borrowed frame with different bytes.
    pub fn accept(self: Pull, inbox: *Inbox, ticket: frames.Ticket) !imports.Decision {
        const message = inbox.handed orelse return error.StaleTicket;
        if (!std.meta.eql(message.frame.ticket, ticket)) return error.StaleTicket;
        if (!std.meta.eql(self.request.session, inbox.handle)) return error.StaleSession;
        errdefer inbox.disconnect();
        const active = message.request orelse return error.TransferMismatch;
        if (!std.meta.eql(active, self.request) or message.origin != .local or
            message.frame.kind != .records or message.frame.request_id != self.request.id or
            message.frame.stream_id != self.stream) return error.TransferMismatch;
        try endpoint(inbox, self.importer.binding);
        if (inbox.session.channel.?.scope != null) try inbox.session.authorizeScope(inbox.handle, self.fetch.log.scope);
        const bytes = message.frame.body orelse return error.TransferMismatch;
        const count_offset = wire.records_header_bytes - 4;
        if (bytes.len > self.fetch.credit or bytes.len < count_offset + 4) return error.TransferMismatch;
        const count = std.mem.readInt(u32, bytes[count_offset..][0..4], .little);
        if (count == 0 or count > self.fetch.max_rows) return error.TransferMismatch;
        // The uncompressed body was already charged at reassembly. Charge
        // each record and the signed terminal proof before decoding them.
        try inbox.chargeWork(ticket, 0, count + 1);
        var scratch: [wire.max_rows]receipts.Receipt = undefined;
        const reply = try wire.Records.decode(bytes, &scratch);
        if (reply.request != active.id or reply.first != self.fetch.next or reply.rows.len != count) return error.TransferMismatch;
        const signed = try codec.Head.decode(reply.proof);
        if (!signed.node.eql(self.fetch.log.author) or !std.meta.eql(signed.store_id, self.fetch.log.scope.store_id)) return error.WrongIdentity;
        var witness: Witness = .{ .host = self.importer.authority, .inbox = inbox, .request = active };
        var registrar = self.importer;
        registrar.authority = .{ .context = &witness, .current = Witness.current, .headCurrent = Witness.head };
        // A signed divergent predecessor belongs in quarantine. The importer
        // verifies the complete chain and proof before classifying a fork.
        const decision = try registrar.receive(self.cut, self.serial, reply.proof, reply.rows);
        errdefer decision.deinit(registrar.store.a);
        inbox.release(ticket, true) catch return error.OutcomeUnknown;
        return decision;
    }
};

const Export = @import("peer_export.zig").Export;

/// Serial response cursor. Keep the output buffer, owner and session alive
/// and unchanged until the last fragment is admitted to the carrier. Each
/// call produces at most one frame, so control may run between bulk frames.
pub const Reply = struct {
    owner: Export,
    request: peer.Request,
    stream: u64,
    proof: [codec.head_len]u8,
    body: []const u8,
    offset: u32 = 0,

    /// Enforce the remote request kind and bind its actual leased Fetch.
    /// No detached proof or caller-supplied request number can open a lane.
    pub fn prepare(inbox: *Inbox, ticket: frames.Ticket, owner: Export, proof: *const [codec.head_len]u8, out: []u8) !Reply {
        const message = inbox.handed orelse return error.StaleTicket;
        if (!std.meta.eql(ticket, message.frame.ticket)) return error.StaleTicket;
        if (!std.meta.eql(owner.handle, inbox.handle) or owner.session != inbox.session) return error.StaleSession;
        errdefer inbox.disconnect();
        const active = message.request orelse return error.TransferMismatch;
        if (message.origin != .remote or message.frame.kind != .fetch or
            message.frame.request_id != active.id) return error.TransferMismatch;
        const fetch = try wire.Fetch.decode(message.frame.body orelse return error.TransferMismatch);
        if (inbox.session.channel.?.scope != null) {
            try inbox.session.authorizeScope(inbox.handle, fetch.log.scope);
            if (!fetch.log.scope.eql(owner.binding.log.scope))
                try inbox.session.authorizeScope(inbox.handle, owner.binding.log.scope);
        }
        const stream = message.frame.stream_id;
        const signed = proof.*;
        const head = try codec.Head.decode(&signed);
        if (head.at.seq < fetch.next or head.at.seq - fetch.next >= fetch.max_rows) return error.TransferMismatch;
        try inbox.chargeSend(stream, .{ .visits = head.at.seq - fetch.next + 2 });
        const body = try owner.serve(active.id, fetch, &signed, out);
        try inbox.release(ticket, true);
        return .{ .owner = owner, .request = active, .stream = stream, .proof = signed, .body = body };
    }

    /// The caller supplies the complete authenticated framing overhead for
    /// this packet. Never refund a partially or ambiguously sent frame.
    /// Stop the connection on a send failure and retry from the durable cut.
    pub fn next(self: *Reply, inbox: *Inbox, out: []u8, overhead: u32) !?[]const u8 {
        if (self.offset == self.body.len) return null;
        if (!std.meta.eql(self.request.session, inbox.handle)) return error.StaleSession;
        if (inbox.closed) return error.InboxClosed;
        const limits = inbox.receiver.limits;
        const max_frame = @min(out.len, limits.outer_payload);
        if (max_frame <= frames.header_size) return error.NoSpaceLeft;
        const n: u32 = @intCast(@min(self.body.len - self.offset, max_frame - frames.header_size));
        try inbox.session.checkRequest(self.request);
        if (inbox.session.channel.?.scope != null) try inbox.session.authorizeScope(inbox.handle, self.owner.binding.log.scope);
        const authorized = try self.owner.authority.current(self.owner.authority.context, self.owner.binding, self.owner.source, &self.proof);
        const head = try codec.Head.decode(&self.proof);
        if (authorized.seq < head.at.seq or (authorized.seq == head.at.seq and !authorized.eql(head.at))) return error.AccessDenied;
        try self.owner.source.requireServing();
        const cost: frames.Cost = .{ .wire = @as(u64, n) + frames.header_size + overhead, .decoded = n };
        try inbox.chargeSend(self.stream, cost);
        const frame = try frames.encode(out, .{
            .header = .{ .version = inbox.receiver.version, .kind = .records, .request_id = self.request.id, .stream_id = self.stream, .total = @intCast(self.body.len), .offset = self.offset, .length = n },
            .bytes = self.body[self.offset..][0..n],
        }, inbox.receiver.version, limits);
        self.offset += n;
        if (self.offset == self.body.len) try inbox.finishRemote(self.request);
        return frame;
    }
};
