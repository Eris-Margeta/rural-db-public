//! RU-19 boundary cases through the persisted cap, wire and native index.
const std = @import("std");
const limits = @import("storage/store_limits.zig");
const arena = @import("storage/arena.zig");
const format = @import("storage/grove_format.zig");
const index = @import("storage/grove_receipt_index.zig").Codec(format);
const adapter = @import("server/frame_adapter.zig");
const peer = @import("service/peer_session.zig");
const frames = @import("service/peer_frames.zig");
const hosts = @import("peer_session_test.zig");
const e = std.testing;
const a = e.allocator;
const io = e.io;

test "RU-19 persisted receipt limit rejects the first unsupported cap" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();

    try e.expectError(error.InvalidLimits, limits.write(io, tmp.dir, limits.max_max_receipts + 1));
    try e.expectEqual(null, try limits.read(io, tmp.dir));
    try limits.write(io, tmp.dir, limits.max_max_receipts);
    try e.expectEqual(@as(?usize, limits.max_max_receipts), try limits.read(io, tmp.dir));

    var bytes: [limits.file_size]u8 = undefined;
    const file = try tmp.dir.openFile(io, limits.file_name, .{ .mode = .read_write });
    defer file.close(io);
    try e.expectEqual(bytes.len, try file.readPositionalAll(io, &bytes, 0));
    for ([_]u32{ limits.max_max_receipts + 1, std.math.maxInt(u32) }) |cap| {
        std.mem.writeInt(u32, bytes[limits.magic.len + 4 ..][0..4], cap, .little);
        try file.writePositionalAll(io, &bytes, 0);
        try file.sync(io);
        try e.expectError(error.InvalidLimits, limits.read(io, tmp.dir));
    }
}

test "RU-19 RUR1 transaction length refuses over the selected payload cap before allocation" {
    const maximum = std.math.maxInt(u64);
    const request: adapter.types.Request = .{ .watch = .{
        .scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) },
        .life = @splat(4),
        .after = maximum,
        .credit = adapter.types.max_credit,
    } };
    var packet: [256]u8 = undefined;
    var writer = std.Io.Writer.fixed(&packet);
    try adapter.sendTransactionRequest(a, &writer, .{ .mode = .transaction_v1 }, 1, 0, request);
    const bytes = writer.buffered();
    const length: u32 = @intCast(bytes.len - adapter.frame.header_size);

    var exact = std.Io.Reader.fixed(bytes);
    var accepted = (try adapter.receive(a, &exact, .{
        .kind = .request,
        .mode = .transaction_v1,
        .max_payload = length,
        .order = .{ .exact = 1 },
    })).?.message;
    defer accepted.deinit();
    try e.expectEqualDeep(request, accepted.transaction.request);

    var never = e.FailingAllocator.init(a, .{ .fail_index = 0 });
    // The full header is available but the peer has sent none of its body.
    // Exceeding the selected cap must refuse without reading it or allocating.
    var over = std.Io.Reader.fixed(bytes[0..adapter.frame.header_size]);
    try e.expectError(error.RequestTooLarge, adapter.receive(never.allocator(), &over, .{
        .kind = .request,
        .mode = .transaction_v1,
        .max_payload = length - 1,
        .order = .{ .exact = 1 },
    }));
    try e.expect(!never.has_induced_failure);
}

const IndexSource = struct {
    digest: index.Digest,
    bytes: []const u8,
    reads: usize = 0,

    fn read(ctx: *anyopaque, digest: index.Digest, out: []u8) !usize {
        const self: *IndexSource = @ptrCast(@alignCast(ctx));
        if (!std.mem.eql(u8, &digest, &self.digest)) return error.NotFound;
        if (self.bytes.len > out.len) return error.BufferTooSmall;
        self.reads += 1;
        @memcpy(out[0..self.bytes.len], self.bytes);
        return self.bytes.len;
    }
};

test "RU-19 format-2 receipt index retains wide positions and rejects the first unsupported sequence and offset" {
    const identity: format.Format = .{ .store_id = @splat(1), .node = "local" };
    var hash = format.genesis;
    hash[2] ^= 1;
    const first_wide: u64 = 1 << 32;
    const max_position = std.math.maxInt(u64);
    const last: index.Location = .{
        .seq = format.max_json_integer,
        .segment = 999_999,
        .offset = max_position - 64,
        .frame_len = 64,
        .receipt_hash = hash,
    };
    var narrow = last;
    narrow.seq = first_wide - 1;
    narrow.offset = first_wide - 1;
    var wide = narrow;
    wide.seq = first_wide;
    wide.offset = first_wide;

    const bytes = try index.encodeLeaf(a, identity, &.{ narrow, wide, last });
    defer a.free(bytes);
    const digest = try format.indexPageDigest(bytes);
    var source: IndexSource = .{ .digest = digest, .bytes = bytes };
    const reader: index.Reader = .{ .context = &source, .read = IndexSource.read };
    const root: format.IndexRoot = .{ .digest = digest, .height = 1, .boundary = try last.boundary() };
    try e.expectEqual(max_position, root.boundary.end);

    var never = e.FailingAllocator.init(a, .{ .fail_index = 0 });
    try e.expectError(error.InvalidCacheBudget, index.Index.init(never.allocator(), reader, identity, root, format.index_cache_bytes + 1));
    try e.expect(!never.has_induced_failure);
    try e.expectError(error.OutOfMemory, index.Index.init(never.allocator(), reader, identity, root, format.index_cache_bytes));
    try e.expect(never.has_induced_failure);
    try e.expectEqual(0, source.reads);

    var view = try index.Index.init(e.failing_allocator, reader, identity, root, 0);
    defer view.deinit();
    try e.expectEqualDeep(narrow, try view.lookup(first_wide - 1));
    try e.expectEqualDeep(wide, try view.lookup(first_wide));
    var out: [2]index.Location = undefined;
    try e.expectEqual(2, try view.range(first_wide, max_position, &out));
    try e.expectEqualDeep([2]index.Location{ wide, last }, out);
    const reads = source.reads;
    try e.expectEqual(3, reads);
    try e.expectError(error.NotFound, view.lookup(format.max_json_integer + 1));
    try e.expectEqual(reads, source.reads);

    var overflow = last;
    overflow.offset += 1;
    try e.expectError(error.Corrupt, index.encodeLeaf(e.failing_allocator, identity, &.{overflow}));
    overflow = last;
    overflow.seq += 1;
    try e.expectError(error.Corrupt, index.encodeLeaf(e.failing_allocator, identity, &.{overflow}));
}

test "RU-19 negotiated peer decoded capacity rejects over-budget frames before reassembly" {
    const policy = try hosts.canonicalPolicy();
    const carrier = hosts.carrier(policy, 1);
    var host: hosts.AuthorityFixture = .{ .local = policy };
    var session: peer.Session = .{};
    const handle = try session.bind(carrier, host.witness());
    var offers = try hosts.hellos(carrier, policy);
    offers[0].limits.control_body = 64;
    offers[0].limits.in_flight_decoded = 128;
    offers[1].limits.control_body = 32;
    offers[1].limits.in_flight_decoded = 96;
    const agreement = try session.negotiate(handle, offers[0], offers[1]);
    const negotiated = agreement.frameLimits();
    try e.expectEqual(96, negotiated.in_flight_decoded);
    try e.expectEqual(32, negotiated.control_body);
    const capacity = negotiated.in_flight_decoded - negotiated.control_body;
    try e.expectEqual(64, capacity);

    for ([_]bool{ false, true }) |over| {
        var never = e.FailingAllocator.init(a, .{ .fail_index = 0 });
        const allocator = if (over) never.allocator() else a;
        const life = carrier.remote.life;
        var receiver = try frames.Receiver.init(allocator, life, agreement.protocol, .initiator, negotiated);
        defer receiver.deinit();
        const budget: frames.Cost = .{ .wire = agreement.credit.wire, .decoded = capacity };
        try e.expectError(error.DecodedCapacity, receiver.expectReply(1, 4, .records, .{
            .wire = budget.wire,
            .decoded = capacity + 1,
        }, null));
        _ = try receiver.expectReply(1, 4, .records, budget, null);
        var ledger: frames.CreditLedger = .{
            .life = life,
            .stream_id = 4,
            .ceiling = .{ .wire = agreement.credit.wire, .decoded = agreement.credit.decoded },
        };
        const payload: [64]u8 = @splat('r');
        const piece = if (over) payload[0..1] else &payload;
        var packet: [frames.header_size + payload.len]u8 = undefined;
        const bytes = try frames.encode(&packet, .{
            .header = .{
                .version = agreement.protocol,
                .kind = .records,
                .request_id = 1,
                .stream_id = 4,
                .total = if (over) capacity + 1 else capacity,
                .offset = 0,
                .length = @intCast(piece.len),
            },
            .bytes = piece,
        }, agreement.protocol, negotiated);
        if (over) {
            try e.expectError(error.CallerCreditExceeded, receiver.accept(life, bytes, bytes.len, &ledger));
            try e.expect(!never.has_induced_failure);
            try e.expectEqual(null, receiver.take());
        } else {
            try e.expect((try receiver.accept(life, bytes, bytes.len, &ledger)).complete);
            const message = receiver.take().?;
            try e.expectEqualSlices(u8, &payload, message.body.?);
            try receiver.release(message.ticket, true);
        }
    }
}

test "RU-19 native packed and loose arena reads refuse whole blobs above the cap before allocation" {
    var tmp = e.tmpDir(.{});
    defer tmp.cleanup();
    const exact = "read capacity";
    const too_large = exact ++ "!";

    for ([_]bool{ false, true }) |packed_layout| {
        const path = if (packed_layout) "packed" else "loose";
        const hashes = write: {
            var writer = try arena.Arena.open(a, io, tmp.dir, path, .{ .pack = packed_layout });
            defer writer.close();
            try writer.beginGroup();
            const hashes = [2]arena.Hash{
                try writer.put(exact),
                try writer.put(too_large),
            };
            try writer.commitGroup();
            break :write hashes;
        };
        var reader = try arena.Arena.openReadOnly(a, io, tmp.dir, path, .{ .max_blob_bytes = exact.len });
        defer reader.close();
        if (packed_layout) {
            // Prove the old allocation path is unavoidable in this layout.
            const pack = reader.packs orelse return error.MissingPack;
            try e.expectEqual(too_large.len, (pack.lookup(hashes[1]) orelse return error.MissingPackedBlob).len);
            try e.expectError(error.Corrupt, reader.looseBlobSize(hashes[0]));
        } else {
            try e.expectEqual(null, reader.packs);
            try e.expectEqual(exact.len, try reader.looseBlobSize(hashes[0]));
        }

        const full = try reader.get(a, hashes[0], null);
        defer a.free(full);
        try e.expectEqualStrings(exact, full);
        const span = try reader.get(a, hashes[0], .{ .start = exact.len - 1, .end = std.math.maxInt(u64) });
        defer a.free(span);
        try e.expectEqualStrings(exact[exact.len - 1 ..], span);

        var never = e.FailingAllocator.init(a, .{ .fail_index = 0 });
        for ([_]?arena.Range{ null, .{ .start = 0, .end = 1 } }) |range| {
            try e.expectError(error.Corrupt, reader.get(never.allocator(), hashes[1], range));
            try e.expect(!never.has_induced_failure);
        }
    }
}
