//! Test-only framed cross-process stream. The launcher connects the endpoints
//! over a private duplex pipe. Live identity and transport are fixture inputs.
const std = @import("std");
const Io = std.Io;
const a = std.testing.allocator;
const io = std.testing.io;
const fx = @import("object_transfer_test.zig");
const author = @import("transfer_author_fixture.zig");
const tx = @import("storage/transaction_commit.zig");
const upload = @import("storage/large_upload.zig");
const transfer = @import("service/object_transfer.zig");
const frames = @import("service/peer_frames.zig");
const generate = @import("transaction_large_process_test.zig").generate;
const part_size = @import("storage/large_object.zig").max_part_size;
const leaf = "holder";
const cfg: tx.Config = .{ .scope = fx.scope, .epoch = fx.access.epoch, .authority = fx.access.authority, .max_replies = 2048 };
const check = std.testing.expect;
const equal = std.testing.expectEqual;

const Channel = struct {
    input: *Io.Reader,
    output: *Io.Writer,
    frames_read: u64 = 0,
    complete: u64 = 0,
    payload: u64 = 0,

    fn receive(self: *Channel, side: *fx.Side, dest: transfer.Destination, index: u64, serial: u64, id: u64, interrupt: bool) !void {
        const pull = try dest.start(&side.inbox, index, serial, id, fx.stream, fx.large_budget);
        var scratch: [transfer.wire.want_bytes]u8 = undefined;
        const want = try pull.want.encode(&scratch);
        const receiver = &side.inbox.receiver;
        var frame_buffer: [frames.max_outer_payload]u8 = undefined;
        const request = try frames.encode(&frame_buffer, .{ .header = .{
            .version = receiver.version,
            .kind = .want,
            .request_id = id,
            .stream_id = fx.stream,
            .total = @intCast(want.len),
            .offset = 0,
            .length = @intCast(want.len),
        }, .bytes = want }, receiver.version, receiver.limits);
        try self.output.writeInt(u32, @intCast(request.len), .little);
        try self.output.writeAll(request);
        try self.output.flush();

        while (true) {
            const n = try self.input.takeInt(u32, .little);
            if (n < frames.header_size or n > frames.max_outer_payload) return error.BadStreamLength;
            const complete = try side.receive(try self.input.take(n));
            self.frames_read += 1;
            if (interrupt) {
                try check(!complete);
                try check((try side.inbox.take()) == null);
                return;
            }
            if (complete) break;
        }
        const ticket = (try side.inbox.take()) orelse return error.ExpectedPart;
        const part = try pull.accept(&side.inbox, ticket.frame.ticket);
        const receipt = part.receipt orelse return error.ExpectedNewPart;
        defer receipt.deinit(a);
        try check(!receipt.replayed);
        self.complete += 1;
        self.payload += @min(dest.ref.length - index * part_size, part_size);
    }
};

fn hold(dir: Io.Dir, length: u64, input: *Io.Reader, output: *Io.Writer) !void {
    const count: u64 = 1 + (length - 1) / part_size;
    const root = (try input.takeArray(34)).*;
    const raw = (try input.takeArray(32)).*;
    // Independently derive the expected logical digest. A self-consistent
    // but unrelated source cannot pass by substituting all the input bytes.
    {
        const buf = try a.alloc(u8, part_size);
        defer a.free(buf);
        var digest = std.crypto.hash.Blake3.init(.{});
        for (0..@intCast(count)) |i| digest.update(generate(buf, length, i));
        var own: [32]u8 = undefined;
        digest.final(&own);
        try equal(own, raw);
    }
    var permissions = fx.Permissions{ .ref = .{
        .scope = fx.scope,
        .generation = 1,
        .length = length,
        .part_size = part_size,
        .class = .model,
        .root = root,
        .raw_blake3 = raw,
    } };
    var channel = Channel{ .input = input, .output = output };
    try tx.create(a, io, dir, leaf, cfg, &.{fx.seed});
    {
        var store = try tx.open(a, io, dir, leaf, cfg);
        defer store.close();
        var side: fx.Side = undefined;
        try side.openLarge(101, .initiator);
        defer side.inbox.disconnect();
        const dest = permissions.destination(&store);
        (try dest.begin(&side.inbox, 1, 1)).deinit(a);
        try channel.receive(&side, dest, count - 1, 2, 1, false);
        try channel.receive(&side, dest, 0, 3, 3, true);
        try equal(2, store.head.generation);
        try equal(count - 1, store.part_debt);
    }
    const finish_serial = count + 2;
    {
        var store = try tx.open(a, io, dir, leaf, cfg);
        defer store.close();
        var side: fx.Side = undefined;
        try side.openLarge(102, .initiator);
        defer side.inbox.disconnect();
        const dest = permissions.destination(&store);
        var ranges: [2]upload.Interval = undefined;
        const gaps = try dest.missing(&side.inbox, null, &ranges, 128, 1024);
        try check(gaps.next == null);
        try std.testing.expectEqualSlices(upload.Interval, &.{.{ .first = 0, .end = count - 1 }}, gaps.intervals);
        for (0..@intCast(gaps.intervals[0].end)) |i| {
            try channel.receive(&side, dest, i, 3 + i, 1 + 2 * i, false);
            if ((i + 1) % 64 == 0) std.debug.print("RU10 progress {d}/{d} complete\n", .{ channel.complete, count });
        }
        try equal(0, store.part_debt);
        try equal(count, channel.complete);
        try equal(length, channel.payload);
        const result = try dest.finish(&side.inbox, finish_serial);
        defer result.receipt.deinit(a);
        try check(!result.receipt.replayed);
        try equal(root, result.root);
        try equal(fx.seed.maximum, (try store.balance(fx.access, fx.seed.resource, fx.seed.id)).?.free);
    }
    {
        var store = try tx.open(a, io, dir, leaf, cfg);
        defer store.close();
        var side: fx.Side = undefined;
        try side.openLarge(103, .initiator);
        defer side.inbox.disconnect();
        const dest = permissions.destination(&store);
        const before = try side.inbox.usage(fx.stream);
        const replay = try dest.finish(&side.inbox, finish_serial);
        defer replay.receipt.deinit(a);
        try check(replay.receipt.replayed);
        try equal(root, replay.root);
        try equal(before, try side.inbox.usage(fx.stream));
        try equal(finish_serial, store.head.generation);
        try equal(1, store.pin_debt);
        const n = try input.takeInt(u32, .little);
        if (n != transfer.Confirmation.frame_size) return error.BadStreamLength;
        try check(try side.receive(try input.take(n)));
        const message = (try side.inbox.take()) orelse return error.MissingProbe;
        var ack: [frames.header_size + transfer.wire.Complete.size]u8 = undefined;
        var proof = try transfer.ConfirmationReply.prepare(&side.inbox, message.frame.ticket, dest, fx.large_credit, &ack, 34);
        var turns: u64 = 0;
        while (turns < count) {
            turns += 1;
            if (try proof.next(&side.inbox)) |frame| {
                try equal(count, turns);
                try output.writeInt(u32, @intCast(frame.len), .little);
                try output.writeAll(frame);
                try output.flush();
                break;
            }
        }
        try check(proof.stopped);
        try equal(finish_serial, store.head.generation);
    }
    std.debug.print("\nRU10 holder parts={d} payload={d} frames={d} recovered=2 finish_retry_payload=0 blake3={s}\n", .{ channel.complete, channel.payload, channel.frames_read, std.fmt.bytesToHex(raw, .lower) });
}

test "RU10 paired stream receives exactly the missing leaves across a holder restart" {
    const env = std.testing.environ;
    const role = env.getPosix("RURAL_PEER_STREAM_ROLE") orelse return error.MissingStreamRole;
    const mode = env.getPosix("RURAL_PEER_STREAM_MODE") orelse return error.MissingStreamMode;
    const scratch = env.getPosix("RURAL_PEER_STREAM_SCRATCH") orelse return error.MissingStreamScratch;
    if (!std.fs.path.isAbsolute(scratch)) return error.InvalidStreamScratch;
    const length: u64 = if (std.mem.eql(u8, mode, "full")) (1 << 32) + 131071 else if (std.mem.eql(u8, mode, "smoke")) 2 * part_size + 131071 else return error.InvalidStreamMode;
    const parent = try Io.Dir.openDirAbsolute(io, scratch, .{ .follow_symlinks = false });
    defer parent.close(io);
    var nonce: [12]u8 = undefined;
    try io.randomSecure(&nonce);
    const name = "ru10-" ++ std.fmt.bytesToHex(nonce, .lower);
    try parent.createDir(io, name, .fromMode(0o700));
    defer parent.deleteTree(io, name) catch |err| std.debug.panic("cannot clean stream test: {s}", .{@errorName(err)});
    const directory = try parent.openDir(io, name, .{ .follow_symlinks = false });
    defer directory.close(io);
    var read_buffer: [64 << 10]u8 = undefined;
    var write_buffer: [64 << 10]u8 = undefined;
    var input = Io.File.stdin().readerStreaming(io, &read_buffer);
    var output = Io.File.stdout().writerStreaming(io, &write_buffer);
    if (std.mem.eql(u8, role, "author")) {
        try author.send(directory, length, &input.interface, &output.interface);
    } else if (std.mem.eql(u8, role, "holder")) {
        try hold(directory, length, &input.interface, &output.interface);
    } else return error.InvalidStreamRole;
    std.debug.print("\nRU10 role={s} PASS length={d}\n", .{ role, length });
}
