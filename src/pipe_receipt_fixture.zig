//! Signed RU-09 receipt recovery over the paired RU-08 process carrier.
const std = @import("std");
const t = std.testing;
const a = t.allocator;
const io = t.io;
const frames = @import("service/peer_frames.zig");
const pipe = @import("service/peer_pipe.zig");
const tcp = @import("transport/pipe_tcp.zig");
const records = @import("service/peer_records.zig");
const inbox_api = @import("service/peer_inbox.zig");
const Inbox = inbox_api.Inbox;
const pull = @import("service/peer_pull.zig");
const author = @import("peer_export_test.zig");
const holder = @import("peer_pull_test.zig");
const export_log = @import("service/peer_export.zig");
const imports = @import("storage/replica_import.zig");
const codec = @import("storage/replica_codec.zig");
const check = @import("storage/replica_check.zig");
const receipts = @import("storage/receipt_log.zig");
const tx = @import("storage/transaction_commit.zig");
const fx = @import("storage/replica_codec_test.zig");

const source_name = "receipt-author";
const holder_name = "receipt-holder";
const event = "event";
const body = "{\"result\":7}";
const stream_id = 42;
const rows_per_range = 2;
const count = 4;
const small_packet = 4096 + 4;
const fragments_per_range = 2;
const record_wire = small_packet * fragments_per_range;
const per_range: frames.Cost = .{ .wire = record_wire, .decoded = 3072, .visits = rows_per_range + 1 };
const stream_credit: frames.Cost = .{ .wire = 2 * per_range.wire, .decoded = 2 * per_range.decoded, .visits = 2 * per_range.visits };
const decoded_per_range = records.records_header_bytes + rows_per_range * (records.min_framed_row_bytes + event.len - 1 + body.len - 2);
pub const visits = stream_credit.visits;
pub const first_wire = (1 + fragments_per_range) * small_packet;
pub const total_wire = 3 * first_wire + small_packet;

pub const Wire = struct {
    reader: *std.Io.Reader,
    writer: *std.Io.Writer,
    decoder: *tcp.Decoder,
    link: *pipe.Link,

    fn send(self: Wire, plain: []const u8) !void {
        var output: [tcp.max_packet_len]u8 = undefined;
        const packet = try self.link.seal(plain, &output);
        try t.expectEqual(small_packet, packet.len);
        try tcp.write(.data, self.writer, packet);
    }

    fn receive(self: Wire, out: []u8) ![]const u8 {
        const packet = (try self.decoder.read(.data, self.reader)) orelse return error.UnexpectedStreamEnd;
        try t.expectEqual(small_packet, packet.len);
        return self.link.open(packet, out);
    }

    fn control(self: Wire, inbox: *const Inbox, kind: frames.Kind, id: u64, bytes: []const u8) !void {
        var scratch: [512]u8 = undefined;
        const version = inbox.receiver.version;
        const frame = try frames.encode(&scratch, .{ .header = .{
            .version = version,
            .kind = kind,
            .request_id = id,
            .stream_id = stream_id,
            .total = @intCast(bytes.len),
            .offset = 0,
            .length = @intCast(bytes.len),
        }, .bytes = bytes }, version, inbox.receiver.limits);
        try self.send(frame);
    }

    fn ingest(self: Wire, inbox: *Inbox) !inbox_api.Ingest {
        var output: [frames.max_outer_payload]u8 = undefined;
        return inbox.receive(self.link.channel.remote.life, try self.receive(&output), small_packet);
    }
};

pub const Transfer = struct {
    boundary: [2]codec.Position,
    statements: [2][codec.head_len]u8,
    lost_ticket: ?frames.Ticket = null,
    original: imports.Cut = .{},

    pub fn init(dir: std.Io.Dir, role: frames.Role) !Transfer {
        var self: Transfer = .{ .boundary = undefined, .statements = undefined };
        var prev = receipts.genesis;
        for (1..count + 1) |seq| {
            prev = try receipts.v1.chainHash(a, "atlas", seq, prev, event, author.timestamp, body);
            if (seq % rows_per_range == 0) {
                const i = seq / rows_per_range - 1;
                self.boundary[i] = .{ .seq = seq, .hash = prev };
                self.statements[i] = try author.signed("atlas", self.boundary[i]);
            }
        }
        if (role == .initiator) {
            try dir.createDir(io, source_name, .fromMode(0o700));
            const source_dir = try dir.openDir(io, source_name, .{});
            defer source_dir.close(io);
            var source = try author.open(source_dir);
            defer source.close();
            for (1..count + 1) |seq| {
                const row = try source.append("atlas", event, author.timestamp, body);
                defer receipts.freeReceipt(a, row);
                try t.expectEqual(seq, row.seq);
                if (seq % rows_per_range == 0) try t.expectEqual(self.boundary[seq / rows_per_range - 1], author.at(row));
            }
        } else {
            try tx.create(a, io, dir, holder_name, holder.config, &.{});
        }
        return self;
    }

    pub fn run(self: *Transfer, dir: std.Io.Dir, wire: Wire, inbox: *Inbox, role: frames.Role, connection: usize, table: check.InForce) !void {
        try inbox.registerStream(stream_id, stream_credit);
        if (role == .initiator) try self.serve(dir, wire, inbox, connection, table) else try self.receive(dir, wire, inbox, connection, table);
    }

    fn serve(self: *Transfer, dir: std.Io.Dir, wire: Wire, inbox: *Inbox, connection: usize, table: check.InForce) !void {
        const source_dir = try dir.openDir(io, source_name, .{});
        defer source_dir.close(io);
        var source = try export_log.Log.open(a, io, source_dir, author.identity, .{});
        defer source.close();
        try t.expectEqual(count, try source.durable("atlas"));
        const binding: export_log.Binding = .{
            .log = .{ .scope = holder.scope, .author = fx.name("atlas"), .writer_epoch = holder.writer_epoch },
            .remote = fx.name("harbor"),
            .table = check.TableStamp.fromTable(table),
        };
        var exact: ExportAuthority = .{ .source = &source, .binding = binding, .statements = &self.statements, .upper = self.boundary[1] };
        const export_owner: export_log.Export = .{
            .source = &source,
            .session = inbox.session,
            .handle = inbox.handle,
            .binding = binding,
            .table = table,
            .authority = .{ .context = &exact, .current = ExportAuthority.current },
        };
        const first_id = requestId(connection, 0);
        try serveRange(wire, inbox, export_owner, &self.statements[0], first_id);
        if (connection == 2) {
            try serveRange(wire, inbox, export_owner, &self.statements[1], requestId(connection, 1));
            var output: [frames.max_outer_payload]u8 = undefined;
            const packet = try wire.receive(&output);
            const receipt = try frames.decode(packet, inbox.receiver.version, inbox.receiver.limits);
            try t.expectEqual(.ack, receipt.header.kind);
            try t.expectEqual(requestId(connection, 1), receipt.header.request_id);
            try t.expectEqual(stream_id, receipt.header.stream_id);
            try t.expectEqual(receipt.bytes.len, receipt.header.total);
            try t.expectEqual(0, receipt.header.offset);
            const expected = try ack(self.boundary[1]);
            try t.expectEqualSlices(u8, &expected, receipt.bytes);
        }
        const wire_observed = try inbox.usage(stream_id);
        try expectUsage(wire_observed.send.used, connection, true);
    }

    fn receive(self: *Transfer, dir: std.Io.Dir, wire: Wire, inbox: *Inbox, connection: usize, table: check.InForce) !void {
        {
            var store = try tx.open(a, io, dir, holder_name, holder.config);
            defer store.close();
            var mapping: holder.Mapping = .{ .head = &self.statements[0] };
            const importer = mapping.importer(&store, table);
            const cut = try importer.current();
            if (connection == 1) {
                try t.expectEqual(imports.Cut{}, cut);
                self.original = cut;
                const pending = try fetchRange(wire, inbox, importer, cut, 1, requestId(connection, 0));
                self.lost_ticket = pending.ticket;
                try expectUsage((try inbox.usage(stream_id)).receive.used, 1, false);
                store.hook = .{ .context = &mapping, .visit = holder.loseReply };
                try t.expectError(error.OutcomeUnknown, pending.fetch.accept(inbox, pending.ticket));
                return;
            }
            try t.expectEqual(self.boundary[0], cut.end);
            try t.expectEqual(1, cut.revision);
            const lost = self.lost_ticket orelse return error.TestMissingTicket;
            const pending = try fetchRange(wire, inbox, importer, self.original, 1, requestId(connection, 0));
            try t.expect(!std.meta.eql(lost.life, pending.ticket.life));
            try t.expectError(error.StaleTicket, pending.fetch.accept(inbox, lost));
            const recovered = try pending.fetch.accept(inbox, pending.ticket);
            defer recovered.deinit(a);
            try t.expect(recovered.published.replayed);
            try t.expectEqual(1, recovered.published.generation);
            try t.expectEqual(1, store.head.live_replies);
            try t.expectEqual(cut, try importer.current());

            mapping.head = &self.statements[1];
            const tail = try fetchRange(wire, inbox, importer, cut, 2, requestId(connection, 1));
            const published = try tail.fetch.accept(inbox, tail.ticket);
            defer published.deinit(a);
            try t.expect(!published.published.replayed);
            try t.expectEqual(2, published.published.generation);
            try t.expectEqual(2, store.head.live_replies);
            try expectUsage((try inbox.usage(stream_id)).receive.used, connection, true);
        }
        var store = try tx.open(a, io, dir, holder_name, holder.config);
        defer store.close();
        var mapping: holder.Mapping = .{ .head = &self.statements[1] };
        const end = try mapping.importer(&store, table).current();
        try t.expectEqual(self.boundary[1], end.end);
        try t.expectEqual(2, end.revision);
        try t.expectEqual(2, store.head.live_replies);
        const receipt = try ack(end.end);
        try wire.control(inbox, .ack, requestId(connection, 1), &receipt);
    }
};

fn requestId(connection: usize, range: usize) u64 {
    return 2 * (connection + range);
}

fn ack(end: codec.Position) ![44]u8 {
    return (try end.encode()) ++ [2]u8{ 2, 1 }; // Two decisions, one replay.
}

const ExportAuthority = struct {
    source: *const export_log.Log,
    binding: export_log.Binding,
    statements: *const [2][codec.head_len]u8,
    upper: codec.Position,

    fn current(context: *anyopaque, binding: export_log.Binding, source: *const export_log.Log, proof: *const [codec.head_len]u8) !codec.Position {
        const self: *const ExportAuthority = @ptrCast(@alignCast(context));
        if (source != self.source or !std.meta.eql(binding, self.binding)) return error.AccessDenied;
        for (self.statements) |allowed| if (std.mem.eql(u8, &allowed, proof)) return self.upper;
        return error.AccessDenied;
    }
};

fn serveRange(wire: Wire, inbox: *Inbox, export_owner: export_log.Export, proof: *const [codec.head_len]u8, id: u64) !void {
    try t.expect((try wire.ingest(inbox)).fragment);
    const request = (try inbox.take()) orelse return error.TestMissingFetch;
    try t.expectEqual(id, request.frame.request_id);
    var body_buffer: [3072]u8 = undefined;
    var reply = try pull.Reply.prepare(inbox, request.frame.ticket, export_owner, proof, &body_buffer);
    try t.expectEqual(decoded_per_range, reply.body.len);
    const chunk = (reply.body.len + fragments_per_range - 1) / fragments_per_range;
    var fragment: [3072]u8 = undefined;
    for (0..fragments_per_range) |_| {
        const plain_len = frames.header_size + @min(chunk, reply.body.len - reply.offset);
        const overhead: u32 = @intCast(small_packet - plain_len);
        const packet = (try reply.next(inbox, fragment[0 .. frames.header_size + chunk], overhead)) orelse return error.TestShortReply;
        try t.expectEqual(plain_len, packet.len);
        try wire.send(packet);
    }
    try t.expectEqual(reply.body.len, reply.offset);
}

fn fetchRange(wire: Wire, inbox: *Inbox, importer: imports.Import, cut: imports.Cut, serial: u64, id: u64) !struct { fetch: pull.Pull, ticket: frames.Ticket } {
    const fetch = try pull.Pull.start(inbox, importer, cut, serial, id, stream_id, rows_per_range, per_range);
    var request: [records.fetch_bytes]u8 = undefined;
    try wire.control(inbox, .fetch, id, try fetch.fetch.encode(&request));
    for (0..fragments_per_range) |n| try t.expectEqual(n + 1 == fragments_per_range, (try wire.ingest(inbox)).fragment);
    const message = (try inbox.take()) orelse return error.TestMissingRecords;
    try t.expectEqual(decoded_per_range, message.frame.body.?.len);
    return .{ .fetch = fetch, .ticket = message.frame.ticket };
}

fn expectUsage(usage: frames.Cost, ranges: usize, charged_visits: bool) !void {
    try t.expectEqual(frames.Cost{
        .wire = ranges * record_wire,
        .decoded = ranges * decoded_per_range,
        .visits = if (charged_visits) ranges * per_range.visits else 0,
    }, usage);
}
