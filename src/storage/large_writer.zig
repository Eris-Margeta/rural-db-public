//! Incremental staging of immutable RLO1 objects. The caller serializes access
//! to the Arena and protects staged data from collection. A failed or abandoned
//! writer may leave unreachable blobs. It does not update a head or acquire pins.
const std = @import("std");
const arena = @import("arena.zig");
const manifest = @import("large_object.zig");
const Blake3 = std.crypto.hash.Blake3;

pub const Options = struct {
    part_size: u32 = manifest.default_part_size,
    length_limit: u64 = std.math.maxInt(u64),
    expected_length: ?u64 = null,
};

pub const Result = struct {
    root: arena.Hash,
    length: u64,
    raw_blake3: [Blake3.digest_length]u8,
};

const max_level = manifest.rootLevel(manifest.min_part_size, std.math.maxInt(u64)) catch unreachable;

const PendingPage = struct {
    addresses: [manifest.fanout]arena.Hash = undefined,
    count: usize = 0,
    length: u64 = 0,
};

const Entry = struct { address: arena.Hash, length: u64 };

pub const Writer = struct {
    allocator: std.mem.Allocator,
    store: *arena.Arena,
    options: Options,
    top_level: u8,
    part: []u8,
    part_len: usize = 0,
    length: u64 = 0,
    digest: Blake3 = Blake3.init(.{}),
    pending: [max_level + 1]PendingPage = @splat(.{}),
    state: enum { open, failed, finished } = .open,

    pub fn init(allocator: std.mem.Allocator, store: *arena.Arena, options: Options) !Writer {
        if (store.group != null) return error.GroupActive;
        const budget = options.expected_length orelse options.length_limit;
        if (budget > options.length_limit) return error.InvalidLength;
        const top_level = try manifest.rootLevel(options.part_size, budget);
        return .{
            .allocator = allocator,
            .store = store,
            .options = options,
            .top_level = top_level,
            .part = try allocator.alloc(u8, options.part_size),
        };
    }

    pub fn deinit(self: *Writer) void {
        self.allocator.free(self.part);
        self.* = undefined;
    }

    /// Accept an arbitrary producer chunk. A rejected chunk cannot stage a
    /// prefix of itself for a length error. Any error ends this writer's upload.
    pub fn write(self: *Writer, bytes: []const u8) !void {
        try self.requireOpen();
        errdefer self.state = .failed;
        if (self.store.group != null) return error.GroupActive;
        if (bytes.len > self.options.length_limit - self.length) return error.LengthLimitExceeded;
        if (self.options.expected_length) |expected| {
            if (bytes.len > expected - self.length) return error.LengthMismatch;
        }
        var remaining = bytes;
        while (remaining.len != 0) {
            const count = @min(remaining.len, self.part.len - self.part_len);
            @memcpy(self.part[self.part_len..][0..count], remaining[0..count]);
            self.part_len += count;
            remaining = remaining[count..];
            if (self.part_len == self.part.len) try self.stagePart();
        }
        self.length += bytes.len;
        self.digest.update(bytes);
    }

    /// Stage the final part and canonical root, and return the raw-byte digest.
    /// A failed finish is terminal. Arena durability follows its sync option.
    pub fn finish(self: *Writer) !Result {
        try self.requireOpen();
        errdefer self.state = .failed;
        if (self.store.group != null) return error.GroupActive;
        if (self.options.expected_length) |expected| {
            if (expected != self.length) return error.LengthMismatch;
        }
        if (self.part_len != 0) try self.stagePart();

        const level = try manifest.rootLevel(self.options.part_size, self.length);
        for (0..level) |depth| {
            if (self.pending[depth].count == 0) continue;
            const child = try self.stagePage(@intCast(depth), .nonroot);
            try self.add(@intCast(depth + 1), child);
        }
        const root = if (self.length != 0 and self.pending[level].count == 0) carried: {
            // A root with all child slots filled was staged and carried upwards.
            // Its canonical root encoding is identical to what we staged.
            std.debug.assert(level < self.top_level);
            const parent = &self.pending[level + 1];
            std.debug.assert(parent.count == 1 and parent.length == self.length);
            break :carried parent.addresses[0];
        } else (try self.stagePage(level, .root)).address;

        var result: Result = .{ .root = root, .length = self.length, .raw_blake3 = undefined };
        self.digest.final(&result.raw_blake3);
        self.state = .finished;
        return result;
    }

    fn requireOpen(self: *const Writer) !void {
        switch (self.state) {
            .open => {},
            .failed => return error.WriterFailed,
            .finished => return error.WriterFinished,
        }
    }

    fn stagePart(self: *Writer) !void {
        const address = try self.store.put(self.part[0..self.part_len]);
        try self.add(0, .{ .address = address, .length = self.part_len });
        self.part_len = 0;
    }

    fn add(self: *Writer, first_level: u8, first_entry: Entry) !void {
        var level = first_level;
        var entry = first_entry;
        while (true) : (level += 1) {
            const page = &self.pending[level];
            page.addresses[page.count] = entry.address;
            page.count += 1;
            // The page covers disjoint accepted bytes within the checked budget.
            page.length += entry.length;
            if (page.count != manifest.fanout or level == self.top_level) return;
            entry = try self.stagePage(level, .nonroot);
        }
    }

    fn stagePage(self: *Writer, level: u8, position: manifest.Position) !Entry {
        const page = &self.pending[level];
        var buffer: [manifest.max_page_bytes]u8 = undefined;
        const bytes = try manifest.encode(&buffer, .{
            .level = level,
            .part_size = self.options.part_size,
            .length = page.length,
        }, page.addresses[0..page.count], position);
        const entry: Entry = .{ .address = try self.store.put(bytes), .length = page.length };
        page.count = 0;
        page.length = 0;
        return entry;
    }
};

const testing = std.testing;

const VerifyBytes = struct {
    input: []const u8,
    offset: usize = 0,

    fn visitor(self: *VerifyBytes) manifest.Visitor {
        return .{ .context = self, .visitFn = visit };
    }

    fn visit(context: *anyopaque, offset: u64, bytes: []const u8) !void {
        const self: *VerifyBytes = @ptrCast(@alignCast(context));
        try testing.expectEqual(self.offset, offset);
        if (bytes.len > self.input.len - self.offset) return error.TestUnexpectedResult;
        try testing.expectEqualSlices(u8, self.input[self.offset..][0..bytes.len], bytes);
        self.offset += bytes.len;
    }
};

test "RLO1 writer matches Python roots and digests for arbitrary splits and page boundaries" {
    const part_size = manifest.min_part_size;
    const boundary = part_size * manifest.fanout;
    const store_id: [16]u8 = @splat(1);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try arena.Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{ .sync = false, .store_id = store_id });
    defer store.close();
    var reader = try store.retainReader(store_id);
    defer reader.release();
    var adapter = manifest.ArenaSource.init(testing.allocator, reader.source);
    const payload = try testing.allocator.alloc(u8, boundary + part_size);
    defer testing.allocator.free(payload);
    for (payload, 0..) |*byte, i| byte.* = @intCast(i % 251);

    // Generated with rural_stream.ingest, verify and Store.put (ABI 1.9).
    for ([_]struct { len: usize, root: []const u8, digest: []const u8 }{
        .{ .len = 0, .root = "1e20d91123929defa89f377918e75372d09f3a7048701ef1ce9e6ce3bc540d494325", .digest = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262" },
        .{ .len = 1, .root = "1e20ffca9d59632af300012225058d596a96a98a6504d812ce39cbbf2f36caeb142e", .digest = "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213" },
        .{ .len = part_size, .root = "1e20233b6364f463b1979a557286b54d5c017553deae14f250bd0ed4e8ad5b3c8f33", .digest = "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969" },
        .{ .len = boundary - 1, .root = "1e20bfab04c8626052ea742132f3c8144d8a5004595413d59f3e45dc36b1b938e325", .digest = "f73390a9be0df966471208839aeb0402a93a45e056fa02998b6eee97bf96a04e" },
        .{ .len = boundary, .root = "1e20751a9200cb90b9adaf05a1fda38128813a9153c6b68d1f9621c5d5266fbf852b", .digest = "b467afa334cd7dedd76e3a9a4b0e8a5ed278713f2f4e220a682aa30c7fcd140b" },
        .{ .len = boundary + 1, .root = "1e20aa5c22faec2640254d6ad6bb02ff0ed6e0ffeedac0df838ee05075f4ff8994b9", .digest = "7978ac1ee80f7f7c115d25551f9c54cb3a2974cfcb8f5ab93de706350d143286" },
        .{ .len = boundary + part_size, .root = "1e20b4b4a87e9ddfb704fa5684dc74bdb4a2598529dd9d8172e2f4cafbba1571b30c", .digest = "e7c82afab3d66f76f3d56b9c5ad9e06a78617f71c87620368b80c793fc2ec336" },
    }) |example| {
        const input = payload[0..example.len];
        var split = try Writer.init(testing.allocator, &store, .{ .part_size = part_size, .length_limit = input.len, .expected_length = input.len });
        defer split.deinit();
        try split.write("");
        const sizes = [_]usize{ 1, 23, part_size + 7, part_size - 10, 2 };
        var offset: usize = 0;
        var step: usize = 0;
        while (offset < input.len) : (step += 1) {
            const end = @min(input.len, offset + sizes[step % sizes.len]);
            try split.write(input[offset..end]);
            offset = end;
        }
        const result = try split.finish();
        try testing.expectError(error.WriterFinished, split.finish());
        try testing.expectError(error.WriterFinished, split.write(""));
        try testing.expectEqual(input.len, result.length);
        try testing.expectEqualSlices(u8, example.root, &arena.hexName(result.root));
        try testing.expectEqualSlices(u8, example.digest, &std.fmt.bytesToHex(result.raw_blake3, .lower));

        var single = try Writer.init(testing.allocator, &store, .{ .part_size = part_size });
        defer single.deinit();
        try single.write(input);
        try testing.expectEqual(result, try single.finish());

        var decoded = VerifyBytes{ .input = input };
        try testing.expectEqual(result.length, try manifest.visitRange(testing.allocator, adapter.source(), result.root, 0, null, decoded.visitor()));
        try testing.expectEqual(input.len, decoded.offset);
        if (input.len > boundary) {
            decoded.offset = boundary - 2;
            try testing.expectEqual(result.length, try manifest.visitRange(testing.allocator, adapter.source(), result.root, decoded.offset, null, decoded.visitor()));
            try testing.expectEqual(input.len, decoded.offset);
        }
    }
}

test "RLO1 writer keeps raw digest stable when the part size changes" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try arena.Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer store.close();
    var small = try Writer.init(testing.allocator, &store, .{ .part_size = manifest.min_part_size });
    defer small.deinit();
    var large = try Writer.init(testing.allocator, &store, .{ .part_size = manifest.min_part_size * 2 });
    defer large.deinit();
    try small.write("file bytes");
    try large.write("file bytes");
    const first = try small.finish();
    const second = try large.finish();
    try testing.expect(!std.mem.eql(u8, &first.root, &second.root));
    try testing.expectEqual(first.raw_blake3, second.raw_blake3);
}

test "RLO1 writer refuses length violations before staging bytes from the rejected call" {
    const size = manifest.min_part_size;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try arena.Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer store.close();
    try testing.expectError(error.InvalidPartSize, Writer.init(testing.failing_allocator, &store, .{ .part_size = size + 1 }));
    try testing.expectError(error.InvalidLength, Writer.init(testing.failing_allocator, &store, .{ .length_limit = 0, .expected_length = 1 }));

    const part = "a" ** size;
    var limited = try Writer.init(testing.allocator, &store, .{ .part_size = size, .length_limit = size });
    defer limited.deinit();
    try testing.expectError(error.LengthLimitExceeded, limited.write(part ++ "a"));
    try testing.expectError(error.WriterFailed, limited.finish());
    try testing.expect(!(try store.has(arena.blake3Multihash(part))));

    var exact = try Writer.init(testing.allocator, &store, .{ .part_size = size, .expected_length = size });
    defer exact.deinit();
    try testing.expectError(error.LengthMismatch, exact.write(part ++ "a"));
    try testing.expectError(error.WriterFailed, exact.finish());
    try testing.expect(!(try store.has(arena.blake3Multihash(part))));

    var short = try Writer.init(testing.allocator, &store, .{ .part_size = size, .expected_length = 2 });
    defer short.deinit();
    try short.write("s");
    try testing.expectError(error.LengthMismatch, short.finish());
    try testing.expectError(error.WriterFailed, short.write("t"));
    try testing.expect(!(try store.has(arena.blake3Multihash("s"))));
}

test "RLO1 writer is terminal after Arena publication fails" {
    const fault = @import("grove_fault_io.zig");
    const Hook = struct {
        fn failSecondWrite(_: *const anyopaque, point: fault.Point, ordinal: u64) fault.Action {
            return if (point == .metadata_write and ordinal == 2) .no_space else .proceed;
        }
    };
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try arena.Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer store.close();
    var writer = try Writer.init(testing.allocator, &store, .{ .part_size = manifest.min_part_size });
    defer writer.deinit();
    store.fault.context = &store;
    store.fault.callback = Hook.failSecondWrite;
    try writer.write("staged part");
    try testing.expectError(error.NoSpaceLeft, writer.finish());
    try testing.expect(try store.has(arena.blake3Multihash("staged part")));
    try testing.expectError(error.WriterFailed, writer.finish());
    try testing.expectError(error.WriterFailed, writer.write("retry"));
}

test "RLO1 writer refuses to stage through an active Arena group" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var store = try arena.Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{ .sync = false });
    defer store.close();
    const options: Options = .{ .part_size = manifest.min_part_size };
    var writer = try Writer.init(testing.allocator, &store, options);
    defer writer.deinit();
    try writer.write("pending");
    try store.beginGroup();
    defer store.abortGroup();
    try testing.expectError(error.GroupActive, Writer.init(testing.failing_allocator, &store, options));
    try testing.expectError(error.GroupActive, writer.finish());
    try testing.expectError(error.WriterFailed, writer.finish());
    try testing.expect(!(try store.has(arena.blake3Multihash("pending"))));
}
