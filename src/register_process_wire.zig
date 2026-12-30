//! RU-17 private message codec for the supervised voter experiment.
const std = @import("std");
const t = @import("storage/transaction_types.zig");
const records = @import("storage/transaction_records.zig");
const replica = @import("storage/register_replica.zig");
const Entry = @import("storage/register_projection.zig").Entry;
const Reader = @import("storage/store_payload.zig").Reader;

pub const Op = enum(u8) { current = 1, at = 2, observe = 3, vote = 4, append = 5 };

const request_magic = "RURVPQ01";
const reply_magic = "RURVPA01";
const fetch_magic = "RURVFQ01";
const chunk_magic = "RURVFA01";
const header_size = @sizeOf(u64) + @sizeOf(t.Id) + @sizeOf(u8);
const head_size = 1 + 2 * @sizeOf(u64) + @sizeOf(t.Id) + @sizeOf(t.Hash) + Entry.encoded_size;

pub const Request = struct {
    serial: u64,
    voter: t.Id,
    op: Op,
    prior: ?replica.Head = null,
    term: u64 = 0,
    index: u64 = 0,
    leader: ?t.Id = null,
    entry: ?Entry = null,

    pub const size = request_magic.len + header_size + head_size + 2 * @sizeOf(u64) + @sizeOf(t.Id) + Entry.encoded_size;

    fn validate(self: Request) !void {
        const needs_prior = switch (self.op) {
            .current, .at => false,
            .observe, .vote, .append => true,
        };
        if ((self.prior != null) != needs_prior or
            (self.term != 0) != (self.op == .observe) or
            (self.index != 0) != (self.op == .at) or
            (self.leader != null) != (self.op == .vote)) return error.Malformed;
        switch (self.op) {
            .current, .at, .observe => if (self.entry != null) return error.Malformed,
            .vote => {},
            .append => if (self.entry == null) return error.Malformed,
        }
        if (self.leader) |id| if (zero(&id)) return error.Malformed;
    }

    pub fn encode(self: Request) ![size]u8 {
        try self.validate();
        return request_magic.* ++ try encodeHeader(self.serial, self.voter, self.op) ++
            try encodeHead(self.prior) ++ little(self.term) ++ little(self.index) ++
            (self.leader orelse @as(t.Id, @splat(0))) ++ try encodeEntry(self.entry);
    }

    pub fn decode(bytes: []const u8) !Request {
        if (bytes.len != size or !std.mem.eql(u8, bytes[0..request_magic.len], request_magic)) return error.Malformed;
        var reader = Reader.init(bytes[request_magic.len..]);
        const header = try decodeHeader(&reader);
        const request: Request = .{
            .serial = header.serial,
            .voter = header.voter,
            .op = header.op,
            .prior = try decodeHead(&reader),
            .term = try reader.int(u64),
            .index = try reader.int(u64),
            .leader = try decodeId(&reader),
            .entry = try decodeEntry(&reader),
        };
        try reader.finish();
        try request.validate();
        return request;
    }
};

pub const Reply = struct {
    serial: u64,
    voter: t.Id,
    op: Op,
    head: ?replica.Head = null,
    entry: ?Entry = null,

    pub const size = reply_magic.len + header_size + head_size + Entry.encoded_size;

    fn validate(self: Reply) !void {
        if ((self.head == null) != (self.op == .at) or (self.op != .at and self.entry != null)) return error.Malformed;
    }

    pub fn encode(self: Reply) ![size]u8 {
        try self.validate();
        return reply_magic.* ++ try encodeHeader(self.serial, self.voter, self.op) ++
            try encodeHead(self.head) ++ try encodeEntry(self.entry);
    }

    pub fn decode(bytes: []const u8) !Reply {
        if (bytes.len != size or !std.mem.eql(u8, bytes[0..reply_magic.len], reply_magic)) return error.Malformed;
        var reader = Reader.init(bytes[reply_magic.len..]);
        const header = try decodeHeader(&reader);
        const reply: Reply = .{
            .serial = header.serial,
            .voter = header.voter,
            .op = header.op,
            .head = try decodeHead(&reader),
            .entry = try decodeEntry(&reader),
        };
        try reader.finish();
        try reply.validate();
        return reply;
    }
};

pub const max_chunk = 3584;

/// A zero-length fetch probes the size of the object at a fixed donor tip.
pub const Fetch = struct {
    serial: u64,
    voter: t.Id,
    tip: t.Hash,
    address: t.Hash,
    total: u64 = 0,
    offset: u64 = 0,
    length: u16 = 0,

    pub const size = fetch_magic.len + 3 * @sizeOf(u64) + @sizeOf(t.Id) + 2 * @sizeOf(t.Hash) + @sizeOf(u16);

    fn validate(self: Fetch) !void {
        if (self.serial == 0 or zero(&self.voter)) return error.Malformed;
        _ = records.valid(self.tip) catch return error.Malformed;
        _ = records.valid(self.address) catch return error.Malformed;
        if (self.length == 0) {
            if (self.total != 0 or self.offset != 0) return error.Malformed;
        } else if (self.length > max_chunk or self.offset > self.total or self.length > self.total - self.offset) {
            return error.Malformed;
        }
    }

    pub fn encode(self: Fetch) ![size]u8 {
        try self.validate();
        var length: [@sizeOf(u16)]u8 = undefined;
        std.mem.writeInt(u16, &length, self.length, .little);
        return fetch_magic.* ++ little(self.serial) ++ self.voter ++ self.tip ++ self.address ++
            little(self.total) ++ little(self.offset) ++ length;
    }

    pub fn decode(bytes: []const u8) !Fetch {
        if (bytes.len != size or !std.mem.eql(u8, bytes[0..fetch_magic.len], fetch_magic)) return error.Malformed;
        var reader = Reader.init(bytes[fetch_magic.len..]);
        const request: Fetch = .{
            .serial = try reader.int(u64),
            .voter = (try reader.id()).*,
            .tip = (try reader.take(@sizeOf(t.Hash)))[0..@sizeOf(t.Hash)].*,
            .address = (try reader.take(@sizeOf(t.Hash)))[0..@sizeOf(t.Hash)].*,
            .total = try reader.int(u64),
            .offset = try reader.int(u64),
            .length = try reader.int(u16),
        };
        try reader.finish();
        try request.validate();
        return request;
    }
};

pub const Chunk = struct {
    request: Fetch,
    total: u64,
    bytes: []const u8,

    const prefix_size = chunk_magic.len + Fetch.size + @sizeOf(u64);
    pub const max_size = prefix_size + max_chunk;

    fn validate(self: Chunk) !void {
        if (self.bytes.len != self.request.length) return error.Malformed;
        if (self.request.length != 0 and self.total != self.request.total) return error.Malformed;
    }

    pub fn encode(self: Chunk, buffer: []u8) ![]const u8 {
        const request = try self.request.encode();
        try self.validate();
        const prefix = chunk_magic.* ++ request ++ little(self.total);
        const size = prefix.len + self.bytes.len;
        if (buffer.len < size) return error.BufferTooSmall;
        @memcpy(buffer[0..prefix.len], &prefix);
        @memcpy(buffer[prefix.len..size], self.bytes);
        return buffer[0..size];
    }

    pub fn decode(raw: []const u8, expected: Fetch) !Chunk {
        const request = try expected.encode();
        if (raw.len != prefix_size + expected.length or !std.mem.eql(u8, raw[0..chunk_magic.len], chunk_magic)) return error.Malformed;
        var reader = Reader.init(raw[chunk_magic.len..]);
        if (!std.mem.eql(u8, try reader.take(request.len), &request)) return error.Malformed;
        const chunk: Chunk = .{
            .request = expected,
            .total = try reader.int(u64),
            .bytes = try reader.take(expected.length),
        };
        try reader.finish();
        try chunk.validate();
        return chunk;
    }
};

comptime {
    std.debug.assert(Fetch.size != Request.size);
    std.debug.assert(Fetch.size <= 4096 and Chunk.max_size <= 4096);
}

fn zero(bytes: []const u8) bool {
    return std.mem.allEqual(u8, bytes, 0);
}

fn little(number: u64) [8]u8 {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, number, .little);
    return bytes;
}

const Header = struct { serial: u64, voter: t.Id, op: Op };

fn encodeHeader(serial: u64, voter: t.Id, op: Op) ![header_size]u8 {
    if (serial == 0 or zero(&voter)) return error.Malformed;
    return little(serial) ++ voter ++ [_]u8{@intFromEnum(op)};
}

fn decodeHeader(reader: *Reader) !Header {
    const serial = try reader.int(u64);
    const voter = try decodeId(reader) orelse return error.Malformed;
    const op = std.enums.fromInt(Op, try reader.int(u8)) orelse return error.UnknownOperation;
    if (serial == 0) return error.Malformed;
    return .{ .serial = serial, .voter = voter, .op = op };
}

fn decodeId(reader: *Reader) !?t.Id {
    const id = (try reader.id()).*;
    return if (zero(&id)) null else id;
}

fn encodeEntry(entry: ?Entry) ![Entry.encoded_size]u8 {
    return if (entry) |value| try value.encode() else @splat(0);
}

fn decodeEntry(reader: *Reader) !?Entry {
    const bytes = try reader.take(Entry.encoded_size);
    return if (zero(bytes)) null else try Entry.decode(bytes);
}

fn validateHead(head: replica.Head) !void {
    // The original supervisor protocol has no provenance bit. Never
    // serialize a learned position as an accepted one.
    if (head.learned) return error.Malformed;
    if (head.revision == 0) {
        if (head.term != 0 or head.leader != null or head.last != null or head.digest != null) return error.Malformed;
        return;
    }
    if (head.term == 0) return error.Malformed;
    _ = try records.valid(head.digest orelse return error.Malformed);
    if (head.leader) |id| if (zero(&id)) return error.Malformed;

    const latest_election_steps: u64 = if (head.leader == null) 1 else 2;
    var min_revision = latest_election_steps;
    var max_revision = 2 *| (head.term - 1) +| latest_election_steps;
    if (head.last) |last| {
        if (last.kind != .barrier and last.kind != .decision) return error.Malformed;
        if (last.term > head.term or last.slot.generation >= last.index) return error.Malformed;
        const barriers = last.index - last.slot.generation;
        if (barriers > last.term) return error.Malformed;
        if (last.kind == .barrier and last.index > 1 and barriers < 2) return error.Malformed;
        if (last.kind == .decision and last.slot.generation == 0) return error.Malformed;
        if (last.term == head.term and !std.meta.eql(head.leader, @as(?t.Id, last.leader))) return error.Malformed;

        // The fixed-roster log contains one barrier per accepting term and
        // one generation increase per decision. Each barrier follows an
        // observation and a vote. Older entries precede the current election.
        const later_steps = if (last.term < head.term) latest_election_steps else 0;
        const barrier_steps = std.math.mul(u64, barriers, 2) catch return error.Malformed;
        min_revision = std.math.add(u64, last.index, barrier_steps) catch return error.Malformed;
        min_revision = std.math.add(u64, min_revision, later_steps) catch return error.Malformed;
        max_revision +|= last.index;
    }
    if (head.revision < min_revision or head.revision > max_revision) return error.Malformed;
}

fn encodeHead(head: ?replica.Head) ![head_size]u8 {
    const value = head orelse return @splat(0);
    try validateHead(value);
    return [_]u8{1} ++ little(value.revision) ++ little(value.term) ++
        (value.leader orelse @as(t.Id, @splat(0))) ++ (value.digest orelse @as(t.Hash, @splat(0))) ++
        try encodeEntry(value.last);
}

fn decodeHead(reader: *Reader) !?replica.Head {
    const present = try reader.boolean();
    const bytes = try reader.take(head_size - 1);
    if (!present) {
        if (!zero(bytes)) return error.Malformed;
        return null;
    }
    var fields = Reader.init(bytes);
    const head: replica.Head = .{
        .revision = try fields.int(u64),
        .term = try fields.int(u64),
        .leader = try decodeId(&fields),
        .digest = try records.optional(try fields.take(@sizeOf(t.Hash))),
        .last = try decodeEntry(&fields),
    };
    try fields.finish();
    try validateHead(head);
    return head;
}

test "transaction majority voter wire canonical request and reply round trips" {
    const arena = @import("storage/arena.zig");
    const entry: Entry = .{
        .cluster = @splat(1),
        .configuration = @splat(2),
        .term = 1,
        .leader = @splat(3),
        .index = 1,
        .slot = .{
            .scope = .{ .store_id = @splat(4), .tenant_id = @splat(5), .domain_id = @splat(6) },
            .epoch = 1,
            .generation = 0,
            .descriptor = arena.blake3Multihash("descriptor"),
            .previous = null,
        },
        .kind = .barrier,
    };
    const observed: replica.Head = .{ .revision = 1, .term = 1, .digest = arena.blake3Multihash("observed") };
    const elected: replica.Head = .{ .revision = 2, .term = 1, .leader = entry.leader, .digest = arena.blake3Multihash("elected") };
    const accepted: replica.Head = .{ .revision = 3, .term = 1, .leader = entry.leader, .last = entry, .digest = arena.blake3Multihash("accepted") };
    const observed_again: replica.Head = .{ .revision = 4, .term = 2, .last = entry, .digest = arena.blake3Multihash("observed again") };
    const voter: t.Id = @splat(7);
    var learned = accepted;
    learned.learned = true;
    try std.testing.expectError(error.Malformed, encodeHead(learned));
    const requests = [_]Request{
        .{ .serial = 1, .voter = voter, .op = .current },
        .{ .serial = 2, .voter = voter, .op = .at, .index = 1 },
        .{ .serial = 3, .voter = voter, .op = .observe, .prior = .{}, .term = 1 },
        .{ .serial = 4, .voter = voter, .op = .vote, .prior = observed, .leader = entry.leader },
        .{ .serial = 5, .voter = voter, .op = .append, .prior = elected, .entry = entry },
        .{ .serial = 6, .voter = voter, .op = .observe, .prior = accepted, .term = 2 },
        .{ .serial = 7, .voter = voter, .op = .vote, .prior = observed_again, .leader = entry.leader, .entry = entry },
    };
    for (requests) |request| {
        const encoded = try request.encode();
        const decoded = try Request.decode(&encoded);
        try std.testing.expectEqualDeep(request, decoded);
        try std.testing.expectEqual(encoded, try decoded.encode());
    }
    const replies = [_]Reply{
        .{ .serial = 1, .voter = voter, .op = .current, .head = .{} },
        .{ .serial = 2, .voter = voter, .op = .at },
        .{ .serial = 3, .voter = voter, .op = .observe, .head = observed },
        .{ .serial = 4, .voter = voter, .op = .vote, .head = elected },
        .{ .serial = 5, .voter = voter, .op = .append, .head = accepted },
        .{ .serial = 6, .voter = voter, .op = .observe, .head = observed_again },
        .{ .serial = 7, .voter = voter, .op = .at, .entry = entry },
    };
    for (replies) |reply| {
        const encoded = try reply.encode();
        const decoded = try Reply.decode(&encoded);
        try std.testing.expectEqualDeep(reply, decoded);
        try std.testing.expectEqual(encoded, try decoded.encode());
    }
}

test "transaction majority voter wire rejects invalid or noncanonical messages" {
    const expectError = std.testing.expectError;
    const current: Request = .{ .serial = 1, .voter = @splat(1), .op = .current };
    var request = current;
    request.serial = 0;
    try expectError(error.Malformed, request.encode());
    request = current;
    request.voter = @splat(0);
    try expectError(error.Malformed, request.encode());
    request = current;
    request.prior = .{};
    try expectError(error.Malformed, request.encode());
    request = current;
    request.op = .at;
    try expectError(error.Malformed, request.encode());

    const bytes = try current.encode();
    try expectError(error.Malformed, Request.decode(bytes[0 .. bytes.len - 1]));
    try expectError(error.Malformed, Request.decode(&(bytes ++ [_]u8{0})));
    var altered = bytes;
    altered[request_magic.len + header_size - 1] = 0;
    try expectError(error.UnknownOperation, Request.decode(&altered));
    altered = bytes;
    altered[request_magic.len + header_size + 1] = 1;
    try expectError(error.Malformed, Request.decode(&altered));
    altered = bytes;
    altered[bytes.len - 1] = 1;
    try expectError(error.Corrupt, Request.decode(&altered));

    var reply: Reply = .{ .serial = 1, .voter = current.voter, .op = .current };
    try expectError(error.Malformed, reply.encode());
    reply.head = .{ .revision = 1, .term = 1, .digest = @splat(1) };
    try expectError(error.Corrupt, reply.encode());
    reply.head = .{ .revision = 1, .term = 1, .leader = current.voter, .digest = @import("storage/arena.zig").blake3Multihash("impossible first vote") };
    try expectError(error.Malformed, reply.encode());
    reply.head = .{};
    var reply_bytes = try reply.encode();
    reply_bytes[reply_magic.len + header_size] = 2;
    try expectError(error.Malformed, Reply.decode(&reply_bytes));
}

test "transaction majority voter stream round trips metadata and bounded reads" {
    const arena = @import("storage/arena.zig");
    const probe: Fetch = .{
        .serial = 1,
        .voter = @splat(1),
        .tip = arena.blake3Multihash("donor tip"),
        .address = arena.blake3Multihash("donor object"),
    };
    const probe_bytes = try probe.encode();
    try std.testing.expectEqualDeep(probe, try Fetch.decode(&probe_bytes));

    var buffer: [Chunk.max_size]u8 = undefined;
    for ([_]u64{ 0, max_chunk }) |total| {
        const reply: Chunk = .{ .request = probe, .total = total, .bytes = "" };
        const raw = try reply.encode(&buffer);
        try std.testing.expectEqual(Chunk.prefix_size, raw.len);
        try std.testing.expectEqualDeep(reply, try Chunk.decode(raw, probe));
    }

    var read = probe;
    read.serial += 1;
    read.total = std.math.maxInt(u64);
    read.offset = read.total - max_chunk;
    read.length = max_chunk;
    const read_bytes = try read.encode();
    try std.testing.expectEqualDeep(read, try Fetch.decode(&read_bytes));

    const bytes: [max_chunk]u8 = @splat(0xa6);
    const reply: Chunk = .{ .request = read, .total = read.total, .bytes = &bytes };
    const raw = try reply.encode(&buffer);
    try std.testing.expectEqual(Chunk.max_size, raw.len);
    const decoded = try Chunk.decode(raw, read);
    try std.testing.expectEqualDeep(reply, decoded);
    try std.testing.expectEqual(raw[Chunk.prefix_size..].ptr, decoded.bytes.ptr);
    try std.testing.expectError(error.BufferTooSmall, reply.encode(buffer[0 .. buffer.len - 1]));
}

test "transaction majority voter stream rejects invalid fetch shapes" {
    const arena = @import("storage/arena.zig");
    const expectError = std.testing.expectError;
    const probe: Fetch = .{
        .serial = 1,
        .voter = @splat(1),
        .tip = arena.blake3Multihash("donor tip"),
        .address = arena.blake3Multihash("donor object"),
    };
    inline for (.{
        .{ "serial", 0 },
        .{ "voter", @as(t.Id, @splat(0)) },
        .{ "tip", @as(t.Hash, @splat(0)) },
        .{ "address", @as(t.Hash, @splat(0)) },
        .{ "total", 1 },
        .{ "offset", 1 },
        .{ "length", 1 },
    }) |change| {
        var invalid = probe;
        @field(invalid, change[0]) = change[1];
        try expectError(error.Malformed, invalid.encode());
    }

    var read = probe;
    read.total = std.math.maxInt(u64);
    read.offset = read.total;
    read.length = 1;
    try expectError(error.Malformed, read.encode());
    read.offset = 0;
    read.length = max_chunk + 1;
    try expectError(error.Malformed, read.encode());
    read.total = 1;
    read.offset = 2;
    read.length = 1;
    try expectError(error.Malformed, read.encode());

    const raw = try probe.encode();
    try expectError(error.Malformed, Fetch.decode(raw[0 .. raw.len - 1]));
    try expectError(error.Malformed, Fetch.decode(&(raw ++ [_]u8{0})));
    var altered = raw;
    altered[0] ^= 1;
    try expectError(error.Malformed, Fetch.decode(&altered));
    altered = raw;
    altered[altered.len - @sizeOf(u16)] = 1;
    try expectError(error.Malformed, Fetch.decode(&altered));
}

test "transaction majority voter stream binds replies and rejects invalid chunks" {
    const arena = @import("storage/arena.zig");
    const expectError = std.testing.expectError;
    const read: Fetch = .{
        .serial = 5,
        .voter = @splat(1),
        .tip = arena.blake3Multihash("donor tip"),
        .address = arena.blake3Multihash("donor object"),
        .total = 20,
        .offset = 10,
        .length = 4,
    };
    const reply: Chunk = .{ .request = read, .total = read.total, .bytes = "data" };
    var buffer: [Chunk.max_size]u8 = @splat(0);
    const raw = try reply.encode(&buffer);
    inline for (.{
        .{ "serial", 6 },
        .{ "voter", @as(t.Id, @splat(2)) },
        .{ "tip", arena.blake3Multihash("other tip") },
        .{ "address", arena.blake3Multihash("other object") },
        .{ "total", 21 },
        .{ "offset", 11 },
        .{ "length", 3 },
    }) |change| {
        var other = read;
        @field(other, change[0]) = change[1];
        _ = try other.encode();
        try expectError(error.Malformed, Chunk.decode(raw, other));
    }

    try expectError(error.Malformed, Chunk.decode(raw[0 .. raw.len - 1], read));
    try expectError(error.Malformed, Chunk.decode(buffer[0 .. raw.len + 1], read));
    try expectError(error.Malformed, Chunk.decode(buffer[0..], read));
    buffer[0] ^= 1;
    try expectError(error.Malformed, Chunk.decode(raw, read));
    buffer[0] ^= 1;
    const length_byte = chunk_magic.len + Fetch.size - @sizeOf(u16);
    buffer[length_byte] ^= 1;
    try expectError(error.Malformed, Chunk.decode(raw, read));
    buffer[length_byte] ^= 1;
    buffer[chunk_magic.len + Fetch.size] ^= 1;
    try expectError(error.Malformed, Chunk.decode(raw, read));

    var invalid = reply;
    invalid.total += 1;
    try expectError(error.Malformed, invalid.encode(&buffer));
    invalid = reply;
    invalid.bytes = "";
    try expectError(error.Malformed, invalid.encode(&buffer));
    invalid = reply;
    invalid.request.total = 0;
    invalid.request.offset = 0;
    invalid.request.length = 0;
    try expectError(error.Malformed, invalid.encode(&buffer));
}
