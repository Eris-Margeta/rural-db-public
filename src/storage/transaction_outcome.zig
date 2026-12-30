//! Canonical durable Commit outcome used for exact replay.

const std = @import("std");
const t = @import("transaction_types.zig");

const magic = "RTO1";
const fixed_size = magic.len + 3 * @sizeOf(t.Id) + @sizeOf(t.Id) +
    @sizeOf(u64) + @sizeOf(t.Digest) + @sizeOf(u64) + @sizeOf(u32) + @sizeOf(t.Hash);
const span_header_size = @sizeOf(u32) + 2 * @sizeOf(u64);
pub const max_outcome = fixed_size + t.max_facts * (span_header_size + t.max_stream);

/// The caller owns the returned buffer.
pub fn encode(a: std.mem.Allocator, q: t.Commit, digest: t.Digest, generation: u64) ![]u8 {
    const summary = try summarize(q, generation);
    const bytes = try a.alloc(u8, summary.size);
    errdefer a.free(bytes);
    var writer: Sink(.encode) = .{ .bytes = bytes };
    try writer.outcome(q, digest, generation, summary.count);
    return bytes;
}

/// Verify each canonical byte against the known request and committed
/// generation. No data obtained from the reply is used to size or allocate.
pub fn verify(bytes: []const u8, q: t.Commit, digest: t.Digest, generation: u64) error{Malformed}!void {
    if (bytes.len > max_outcome) return error.Malformed;
    const summary = try summarize(q, generation);
    if (bytes.len != summary.size) return error.Malformed;

    var reader: Sink(.verify) = .{ .bytes = bytes };
    try reader.outcome(q, digest, generation, summary.count);
}

const Summary = struct { size: usize = fixed_size, count: u32 = 0 };

fn summarize(q: t.Commit, generation: u64) error{Malformed}!Summary {
    if (q.serial == 0 or generation == 0 or q.facts.len > t.max_facts or
        q.reply[0] != 0x1e or q.reply[1] != 0x20)
        return error.Malformed;

    var summary: Summary = .{};
    var spans: Spans = .{ .remaining = q.facts };
    while (try spans.next()) |span| {
        summary.size += span_header_size + span.stream.len;
        summary.count += 1;
    }
    return summary;
}

const Span = struct { stream: []const u8, first: u64, last: u64 };

const Spans = struct {
    remaining: []const t.Fact,
    previous: ?[]const u8 = null,

    fn next(self: *Spans) error{Malformed}!?Span {
        if (self.remaining.len == 0) return null;
        const first = self.remaining[0];
        if (first.stream.len == 0 or first.stream.len > t.max_stream or first.sequence == 0)
            return error.Malformed;
        if (self.previous) |previous| {
            if (std.mem.order(u8, previous, first.stream) != .lt) return error.Malformed;
        }

        var last = first.sequence;
        var count: usize = 1;
        for (self.remaining[1..]) |fact| {
            if (!std.mem.eql(u8, first.stream, fact.stream)) break;
            if (fact.sequence <= last or fact.sequence - last != 1) return error.Malformed;
            last = fact.sequence;
            count += 1;
        }
        self.remaining = self.remaining[count..];
        self.previous = first.stream;
        return .{ .stream = first.stream, .first = first.sequence, .last = last };
    }
};

const Mode = enum { encode, verify };

fn Sink(comptime mode: Mode) type {
    return struct {
        const Self = @This();
        bytes: if (mode == .encode) []u8 else []const u8,

        fn put(self: *Self, field: []const u8) error{Malformed}!void {
            if (field.len > self.bytes.len) return error.Malformed;
            const target = self.bytes[0..field.len];
            if (mode == .encode) {
                @memcpy(target, field);
            } else if (!std.mem.eql(u8, target, field)) return error.Malformed;
            self.bytes = self.bytes[field.len..];
        }

        fn int(self: *Self, comptime T: type, value: T) error{Malformed}!void {
            var bytes: [@sizeOf(T)]u8 = undefined;
            std.mem.writeInt(T, &bytes, value, .little);
            try self.put(&bytes);
        }

        fn outcome(self: *Self, q: t.Commit, digest: t.Digest, generation: u64, count: u32) error{Malformed}!void {
            try self.put(magic);
            try self.put(&q.scope.store_id);
            try self.put(&q.scope.tenant_id);
            try self.put(&q.scope.domain_id);
            try self.put(&q.client);
            try self.int(u64, q.serial);
            try self.put(&digest);
            try self.int(u64, generation);
            try self.int(u32, count);

            var spans: Spans = .{ .remaining = q.facts };
            while (try spans.next()) |span| {
                try self.int(u32, @intCast(span.stream.len));
                try self.put(span.stream);
                try self.int(u64, span.first);
                try self.int(u64, span.last);
            }
            try self.put(&q.reply);
            if (self.bytes.len != 0) return error.Malformed;
        }
    };
}

const sample: t.Commit = .{
    .scope = .{ .store_id = @splat(1), .tenant_id = @splat(2), .domain_id = @splat(3) },
    .client = @splat(4),
    .serial = 1,
    .epoch = 2,
    .reply = .{ 0x1e, 0x20 } ++ @as([32]u8, @splat(0x5a)),
};
const sample_digest: t.Digest = @splat(8);

test "transaction outcome canonical stream spans" {
    const a = std.testing.allocator;
    var q = sample;
    q.facts = &.{
        .{ .stream = "k", .sequence = 7, .kind = 1, .schema = 1, .payload = sample.reply },
        .{ .stream = "k", .sequence = 8, .kind = 1, .schema = 1, .payload = sample.reply },
        .{ .stream = "zz", .sequence = 2, .kind = 1, .schema = 1, .payload = sample.reply },
    };
    const bytes = try encode(a, q, sample_digest, 3);
    defer a.free(bytes);
    const expected = magic.* ++ sample.scope.store_id ++ sample.scope.tenant_id ++ sample.scope.domain_id ++
        sample.client ++ .{ 1, 0, 0, 0, 0, 0, 0, 0 } ++ sample_digest ++
        .{ 3, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0 } ++
        .{ 1, 0, 0, 0, 'k', 7, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0 } ++
        .{ 2, 0, 0, 0, 'z', 'z', 2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0 } ++ sample.reply;
    try std.testing.expectEqualSlices(u8, &expected, bytes);
    try verify(bytes, q, sample_digest, 3);
    for (bytes) |*byte| {
        byte.* ^= 1;
        try std.testing.expectError(error.Malformed, verify(bytes, q, sample_digest, 3));
        byte.* ^= 1;
    }
    try std.testing.expectError(error.Malformed, verify(bytes, q, sample_digest, 4));
    try std.testing.expectError(error.Malformed, verify(bytes, q, @splat(7), 3));
    try std.testing.expectError(error.Malformed, verify(bytes[0 .. bytes.len - 1], q, sample_digest, 3));
}

test "transaction outcome empty and malformed spans" {
    const a = std.testing.allocator;
    const bytes = try encode(a, sample, sample_digest, 3);
    defer a.free(bytes);
    try std.testing.expectEqual(fixed_size, bytes.len);
    try verify(bytes, sample, sample_digest, 3);
    var q = sample;
    const fact: t.Fact = .{ .stream = "k", .sequence = 7, .kind = 1, .schema = 1, .payload = sample.reply };
    q.facts = &.{ fact, fact };
    try std.testing.expectError(error.Malformed, verify(bytes, q, sample_digest, 3));
    try std.testing.expectError(error.Malformed, encode(std.testing.failing_allocator, q, sample_digest, 3));
    const max_fact: t.Fact = .{ .stream = "k", .sequence = std.math.maxInt(u64), .kind = 1, .schema = 1, .payload = sample.reply };
    q.facts = &.{ max_fact, fact };
    try std.testing.expectError(error.Malformed, encode(std.testing.failing_allocator, q, sample_digest, 3));
    try std.testing.expectError(error.Malformed, encode(std.testing.failing_allocator, sample, sample_digest, 0));
}

test "transaction outcome hard bound" {
    const a = std.testing.allocator;
    const stream_block = try a.alloc([t.max_stream]u8, t.max_facts);
    defer a.free(stream_block);
    const facts = try a.alloc(t.Fact, t.max_facts);
    defer a.free(facts);
    for (stream_block, facts, 0..) |*stream, *fact, i| {
        @memset(stream, 0x5a);
        stream[0] = @intCast(i);
        fact.* = .{ .stream = stream, .sequence = 1, .kind = 1, .schema = 1, .payload = sample.reply };
    }
    var q = sample;
    q.facts = facts;
    const bytes = try encode(a, q, sample_digest, 3);
    defer a.free(bytes);
    try std.testing.expectEqual(max_outcome, bytes.len);
    try verify(bytes, q, sample_digest, 3);
    const extra = try std.mem.concat(a, u8, &.{ bytes, "x" });
    defer a.free(extra);
    try std.testing.expectError(error.Malformed, verify(extra, q, sample_digest, 3));
}
