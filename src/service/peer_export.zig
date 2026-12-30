//! RU-09 export of an exact signed prefix extension from the local GROVE
//! v1 receipt owner. The host serializes service with policy installation,
//! source ownership and request cancellation through response handoff.

const std = @import("std");
const codec = @import("../storage/replica_codec.zig");
const check = @import("../storage/replica_check.zig");
const receipts = @import("../storage/receipt_log.zig");
const canonical = @import("../storage/receipt_canonical.zig");
const peer = @import("peer_session.zig");
const wire = @import("peer_records.zig");

pub const Log = receipts.Format2(@import("../storage/grove_format.zig"));

pub const Binding = struct {
    log: wire.Log,
    remote: codec.Name,
    table: check.TableStamp,
};

pub const Authority = struct {
    context: *anyopaque,
    /// Independently authorize this live owner, exact signed statement and
    /// fetching peer for the tenant/domain/epoch in binding. A GROVE head
    /// alone authenticates only store and author. Return the trusted upper
    /// frontier for this owner or refuse. Run locally without reentering the
    /// export. The observation must still hold when its result is handed off.
    current: *const fn (*anyopaque, Binding, *const Log, *const [codec.head_len]u8) anyerror!codec.Position,
};

pub const Export = struct {
    source: *Log,
    session: *peer.Session,
    handle: peer.Handle,
    binding: Binding,
    table: check.InForce,
    authority: Authority,

    fn gate(self: Export, request: u64) !void {
        try self.session.authorizeKind(self.handle, @intFromEnum(peer.Kind.fetch));
        if (self.session.phase != .ready) return error.PolicyRequired;
        try self.session.checkRequest(.{ .session = self.handle, .id = request });

        const channel = self.session.channel.?;
        const binding = self.binding;
        const log = binding.log;
        if (channel.scope != null) try self.session.authorizeScope(self.handle, log.scope);
        if (log.writer_epoch == 0 or
            !std.meta.eql(channel.store, log.scope.store_id) or
            !std.meta.eql(self.source.identity.store_id, log.scope.store_id) or
            !std.meta.eql(self.table.table.storeId(), log.scope.store_id) or
            !std.meta.eql(binding.table, self.session.policy.?.table) or
            !std.meta.eql(binding.table, check.TableStamp.fromTable(self.table)) or
            !log.author.eql(channel.local.device.node) or
            !binding.remote.eql(channel.remote.device.node) or
            !std.mem.eql(u8, self.source.identity.node, log.author.slice()))
            return error.AccessDenied;
        _ = try check.checkPeerDevices(self.table, channel.local.device, channel.remote.device);
        if (self.source.durable_mode != .durable or self.source.recovery_only)
            return error.SourceNotDurable;
    }

    /// The caller dispatches a Fetch from the remote side of this request's
    /// authenticated binding and charges transport credit before sending.
    /// No response bytes are produced until policy, durable bounds, chain,
    /// exact signed end and size have all been checked.
    pub fn serve(self: Export, request: u64, fetch: wire.Fetch, proof: *const [codec.head_len]u8, out: []u8) ![]const u8 {
        try self.gate(request);
        if (self.session.channel.?.scope != null) try self.session.authorizeScope(self.handle, fetch.log.scope);
        const binding = self.binding;
        if (!fetch.log.scope.eql(binding.log.scope) or !fetch.log.author.eql(binding.log.author) or
            fetch.log.writer_epoch != binding.log.writer_epoch) return error.AccessDenied;
        if (fetch.next == 0 or fetch.next > codec.max_sequence or fetch.max_rows == 0 or fetch.max_rows > wire.max_rows)
            return error.InvalidFetch;
        const pred: codec.Position = .{ .seq = fetch.next - 1, .hash = fetch.prev };
        _ = try pred.encode();
        // Keep one stable copy for all decisions and for the encoded output.
        const signed = proof.*;
        const head = try check.checkHead(binding.log.scope.store_id, &signed, self.table, .{});
        if (!head.node.eql(binding.log.author)) return error.SourceNotProven;
        if (head.at.seq < fetch.next) return error.RangeUnavailable;
        const count = head.at.seq - fetch.next + 1;
        if (count > fetch.max_rows) return error.RowLimitExceeded;
        const minimum = wire.records_header_bytes + count * wire.min_framed_row_bytes;
        const limits = self.session.agreement.?.limits;
        const data_capacity = limits.in_flight_decoded - limits.control_body;
        const credit = @min(fetch.credit, limits.records_body, data_capacity);
        if (minimum > credit) return error.CreditTooSmall;
        if (minimum > out.len) return error.BufferTooSmall;

        const upper = try self.authority.current(self.authority.context, binding, self.source, &signed);
        _ = try upper.encode();
        if (head.at.seq > upper.seq) return error.BeyondTrustedFrontier;
        const node = binding.log.author.slice();
        if (upper.seq > try self.source.durable(node)) return error.SourceNotDurable;

        const allocator = self.source.base.allocator;
        if (upper.seq == head.at.seq) {
            if (!upper.eql(head.at)) return error.FrontierConflict;
        } else {
            const boundary = try self.source.read(allocator, node, upper.seq, 1);
            defer receipts.freeReceipts(allocator, boundary);
            if (boundary.len != 1 or !std.meta.eql(boundary[0].hash, upper.hash))
                return error.FrontierConflict;
            try canonical.validate(boundary[0].body);
        }

        const rows = try self.source.read(allocator, node, fetch.next, count);
        defer receipts.freeReceipts(allocator, rows);
        if (rows.len != count) return error.RangeUnavailable;
        if (!std.meta.eql(rows[0].prev, pred.hash)) return error.PredecessorMismatch;
        for (rows) |row| try canonical.validate(row.body);
        _ = try check.checkSlice(binding.log.scope.store_id, binding.remote, binding.log.author, self.table, .{
            .head = .{ .bytes = &signed, .known = .{ .own = head.at } },
        }, rows, .{ .end = pred });

        const response: wire.Records = .{
            .request = request,
            .first = fetch.next,
            .prev = pred.hash,
            .proof = &signed,
            .rows = rows,
        };
        const size = try response.encodedLen();
        if (size > credit) return error.CreditTooSmall;
        if (size > out.len) return error.BufferTooSmall;

        const current = try self.authority.current(self.authority.context, binding, self.source, &signed);
        if (!current.eql(upper)) return error.FrontierChanged;
        try self.gate(request);
        try self.source.requireServing();
        return response.encode(out);
    }
};
