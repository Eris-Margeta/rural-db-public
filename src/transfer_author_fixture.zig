//! Test source for the two-process RLO1 transfer fixture. Stdin/stdout
//! carry the already authenticated payloads of a synthetic local channel.
const std = @import("std");
const fx = @import("object_transfer_test.zig");
const generate = @import("transaction_large_process_test.zig").generate;
const frames = @import("service/peer_frames.zig");
const transfer = @import("service/object_transfer.zig");
const tx = @import("storage/transaction_commit.zig");
const media = @import("storage/large_object.zig");
const writer = @import("storage/large_writer.zig");

const a = std.testing.allocator;
const io = std.testing.io;
const part_size = media.max_part_size;
const leaf = "source";
const config: tx.Config = .{
    .scope = fx.access.scope,
    .epoch = fx.access.epoch,
    .authority = fx.access.authority,
    .max_replies = 16,
};

fn publish(parent: std.Io.Dir, length: u64, count: u64, scratch: []u8) !transfer.wire.Ref {
    try tx.create(a, io, parent, leaf, config, &.{});
    var store = try tx.open(a, io, parent, leaf, config);
    defer store.close();
    var object = try writer.Writer.init(a, &store.directory.data, .{
        .part_size = part_size,
        .length_limit = length,
        .expected_length = length,
    });
    defer object.deinit();
    for (0..count) |index| try object.write(generate(scratch, length, index));
    const result = try object.finish();
    const pin: tx.types.Pin = .{
        .id = fx.source_pin,
        .kind = .rlo1,
        .root = result.root,
        .owner = fx.access.client,
        .op = .acquire,
    };
    const published = try store.commit(fx.access, .{
        .scope = fx.scope,
        .client = fx.access.client,
        .serial = 1,
        .epoch = fx.access.epoch,
        .pins = &.{pin},
        .reply = result.root,
    });
    defer published.deinit(a);
    if (published.generation != 1 or published.replayed or result.length != length)
        return error.InvalidSourcePublication;
    return .{
        .scope = fx.scope,
        .root = result.root,
        .generation = published.generation,
        .length = result.length,
        .part_size = part_size,
        .raw_blake3 = result.raw_blake3,
        .class = .model,
    };
}

const Exchange = struct {
    owner: transfer.Owner,
    input: *std.Io.Reader,
    output: *std.Io.Writer,
    body: []u8,
    frame_buffer: [frames.max_outer_payload]u8 = undefined,
    completed_parts: u64 = 0,
    completed_bytes: u64 = 0,

    fn reply(self: *Exchange, side: *fx.Side, id: u64, index: u64, cut: bool) !void {
        const n = try self.input.takeInt(u32, .little);
        if (n < frames.header_size or n > frames.max_outer_payload) return error.InvalidFixtureFrame;
        if (!try side.receive(try self.input.take(n))) return error.IncompleteFixtureWant;

        const message = (try side.inbox.take()) orelse return error.MissingFixtureWant;
        if (message.frame.kind != .want or message.frame.request_id != id or
            message.frame.stream_id != fx.stream)
            return error.UnexpectedFixtureRequest;
        const want = try transfer.wire.Want.decode(message.frame.body orelse return error.MissingFixtureWant);
        if (want.index != index) return error.UnexpectedFixtureRequest;

        var outgoing = try transfer.Reply.prepare(&side.inbox, message.frame.ticket, self.owner, self.body);
        var pages: [transfer.wire.max_pages][]const u8 = undefined;
        const part = try transfer.wire.Part.decode(outgoing.body, &pages);
        const length = @min(part_size, self.owner.ref.length - index * part_size);
        if (part.payload.len != length) return error.UnexpectedFixturePart;

        while (try outgoing.next(&side.inbox, &self.frame_buffer, 34)) |frame| {
            try self.output.writeInt(u32, @intCast(frame.len), .little);
            try self.output.writeAll(frame);
            if (cut) {
                try self.output.flush();
                if (outgoing.offset == 0 or outgoing.offset >= outgoing.body.len)
                    return error.ExpectedPartialFixturePart;
                return;
            }
        }
        try self.output.flush();
        if (cut or outgoing.offset != outgoing.body.len) return error.UnexpectedFixturePart;
        self.completed_parts += 1;
        self.completed_bytes += length;
    }
};

/// The fixture caller supplies a Reader buffered for any allowed frame.
pub fn send(parent: std.Io.Dir, length: u64, input: *std.Io.Reader, output: *std.Io.Writer) !void {
    if (length <= part_size or length > 513 * @as(u64, part_size)) return error.InvalidFixtureLength;
    if (input.buffer.len < frames.max_outer_payload) return error.FixtureReadBufferTooSmall;
    const count = (length - 1) / part_size + 1;
    const scratch = try a.alloc(u8, fx.large_budget.decoded);
    defer a.free(scratch);
    const ref = try publish(parent, length, count, scratch[0..part_size]);

    var store = try tx.open(a, io, parent, leaf, config);
    defer store.close();
    var permissions: fx.Permissions = .{ .ref = ref };
    var exchange: Exchange = .{ .owner = permissions.owner(&store), .input = input, .output = output, .body = scratch };
    try output.writeAll(&ref.root);
    try output.writeAll(&ref.raw_blake3);
    try output.flush();

    {
        var side: fx.Side = undefined;
        try side.openLarge(101, .responder);
        defer side.inbox.disconnect();
        try exchange.reply(&side, 1, count - 1, false);
        try exchange.reply(&side, 3, 0, true);
    }
    {
        var side: fx.Side = undefined;
        try side.openLarge(102, .responder);
        defer side.inbox.disconnect();
        for (0..count - 1) |index| try exchange.reply(&side, 2 * index + 1, index, false);
    }
    if (exchange.completed_parts != count or exchange.completed_bytes != length)
        return error.IncompleteFixtureTransfer;
    // Drop the original completion response. A fresh life must ask the
    // reopened holder to verify its own durable copy, without sending data.
    var side: fx.Side = undefined;
    try side.openLarge(103, .responder);
    defer side.inbox.disconnect();
    var probe: [transfer.Confirmation.frame_size]u8 = undefined;
    const request = try transfer.Confirmation.start(&side.inbox, permissions.authority(), ref, fx.access.epoch, 2, fx.stream, 1024, &probe);
    try output.writeInt(u32, probe.len, .little);
    try output.writeAll(&probe);
    try output.flush();
    const length_on_wire = try input.takeInt(u32, .little);
    if (length_on_wire != frames.header_size + transfer.wire.Complete.size) return error.BadStreamLength;
    if (!try side.receive(try input.take(length_on_wire))) return error.IncompleteAcknowledgment;
    const message = (try side.inbox.take()) orelse return error.MissingAcknowledgment;
    const proof = try request.accept(&side.inbox, message.frame.ticket);
    if (!std.meta.eql(proof.ref, ref)) return error.FixtureDigestMismatch;
    std.debug.print("\nRU10 authenticated session Ack verified bytes={d} epoch={d}\n", .{ proof.ref.length, proof.epoch });
}
