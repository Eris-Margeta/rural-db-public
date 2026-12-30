//! RLO1 immutable manifests and verified half-open range traversal.
//! Callers supply a typed, authorized root and retain its generation for the
//! operation. The codec gives no authority and acquires no storage pin.
const std = @import("std");
const arena = @import("arena.zig");

pub const Hash = arena.Hash;
pub const fanout = 128;
pub const min_part_size: u32 = 4 << 10;
pub const max_part_size: u32 = 8 << 20;
pub const default_part_size: u32 = 4 << 20;
pub const header_bytes = 19;
pub const max_page_bytes = header_bytes + fanout * @sizeOf(Hash);
const magic = "RLO1";

pub const Header = struct {
    level: u8,
    part_size: u32,
    length: u64,
};

pub const Position = enum { root, nonroot };
pub const Page = struct {
    header: Header,
    child_span: u64,
    children: []const Hash,
};

pub const Error = error{ InvalidPage, InvalidPartSize, InvalidAddress, BufferTooSmall };

fn checkPartSize(part_size: u32) Error!void {
    if (part_size < min_part_size or part_size > max_part_size or
        !std.math.isPowerOfTwo(part_size)) return error.InvalidPartSize;
}

/// The capacity of a page may exceed u64. Test the index of the last child
/// instead of multiplying its span by the fanout.
pub fn rootLevel(part_size: u32, length: u64) Error!u8 {
    try checkPartSize(part_size);
    if (length == 0) return 0;
    var level: u8 = 0;
    var span: u64 = part_size;
    while ((length - 1) / span >= fanout) : (level += 1) {
        span *= fanout; // The loop condition proves the product fits in u64.
    }
    return level;
}

fn childSpan(header: Header, position: Position) Error!u64 {
    const length = switch (position) {
        .root => header.length,
        .nonroot => std.math.maxInt(u64),
    };
    const max_level = try rootLevel(header.part_size, length);
    switch (position) {
        .root => if (header.level != max_level) return error.InvalidPage,
        .nonroot => if (header.length == 0 or header.level > max_level) return error.InvalidPage,
    }
    const shift: u6 = @intCast(@as(u16, header.level) * std.math.log2_int(u16, fanout));
    return @as(u64, header.part_size) << shift;
}

fn childCount(length: u64, span: u64) u64 {
    return if (length == 0) 0 else 1 + (length - 1) / span;
}

fn checkAddress(address: Hash) Error!void {
    // Rural's arena addresses are BLAKE3 multihashes with 32-byte digests.
    if (address[0] != 0x1e or address[1] != 0x20) return error.InvalidAddress;
}

/// Encode one page into caller-owned storage. A nonroot page may have one child
/// because its parent fixes the required level even on a short right edge.
pub fn encode(out: []u8, header: Header, children: []const Hash, position: Position) Error![]const u8 {
    const span = try childSpan(header, position);
    if (children.len > fanout or children.len != childCount(header.length, span)) return error.InvalidPage;
    for (children) |address| try checkAddress(address);
    const len = header_bytes + children.len * @sizeOf(Hash);
    if (out.len < len) return error.BufferTooSmall;
    @memcpy(out[0..4], magic);
    out[4] = header.level;
    std.mem.writeInt(u32, out[5..9], header.part_size, .big);
    std.mem.writeInt(u64, out[9..17], header.length, .big);
    std.mem.writeInt(u16, out[17..19], @intCast(children.len), .big);
    @memcpy(out[header_bytes..len], std.mem.sliceAsBytes(children));
    return out[0..len];
}

/// A null expected header selects canonical root rules. Otherwise the expected
/// header comes from an already verified parent and must match exactly.
/// The result borrows the child array from `raw`.
pub fn decode(raw: []const u8, expected: ?Header) Error!Page {
    if (raw.len < header_bytes or !std.mem.eql(u8, raw[0..4], magic)) return error.InvalidPage;
    const header: Header = .{
        .level = raw[4],
        .part_size = std.mem.readInt(u32, raw[5..9], .big),
        .length = std.mem.readInt(u64, raw[9..17], .big),
    };
    if (expected) |want| {
        if (header.level != want.level or header.part_size != want.part_size or
            header.length != want.length) return error.InvalidPage;
    }
    const span = try childSpan(header, if (expected == null) .root else .nonroot);
    const count = std.mem.readInt(u16, raw[17..19], .big);
    if (count > fanout or count != childCount(header.length, span) or
        raw.len != header_bytes + @as(usize, count) * @sizeOf(Hash)) return error.InvalidPage;
    const children = std.mem.bytesAsSlice(Hash, raw[header_bytes..]);
    for (children) |address| try checkAddress(address);
    return .{ .header = header, .child_span = span, .children = children };
}

/// Fetch a complete object into the supplied buffer. Report its actual byte
/// count, or an error if it is absent or larger than the buffer. A source must
/// honor the buffer bound while reading and must never return a truncated part
/// as complete. The traversal independently verifies the returned bytes.
pub const Source = struct {
    context: *anyopaque,
    readFn: *const fn (*anyopaque, Hash, []u8) anyerror!usize,

    fn readVerified(self: Source, address: Hash, buffer: []u8) ![]const u8 {
        try checkAddress(address);
        const len = try self.readFn(self.context, address, buffer);
        if (len > buffer.len) return error.InvalidObjectLength;
        const bytes = buffer[0..len];
        const computed = arena.blake3Multihash(bytes);
        if (!std.mem.eql(u8, &address, &computed)) return error.AddressMismatch;
        return bytes;
    }
};

/// Adapts the native arena's loose, packed and chunked blobs. The allocator and
/// ReadSource lease must outlive the operation. Use a retained reader if the
/// operation can outlive the caller's ordinary Arena access.
pub const ArenaSource = struct {
    allocator: std.mem.Allocator,
    read_source: arena.ReadSource,

    pub fn init(allocator: std.mem.Allocator, read_source: arena.ReadSource) ArenaSource {
        return .{ .allocator = allocator, .read_source = read_source };
    }

    pub fn source(self: *ArenaSource) Source {
        return .{ .context = self, .readFn = read };
    }

    fn read(context: *anyopaque, address: Hash, buffer: []u8) !usize {
        const self: *const ArenaSource = @ptrCast(@alignCast(context));
        var bounded = self.read_source;
        bounded.options.max_blob_bytes = @min(bounded.options.max_blob_bytes, buffer.len);
        // Preserve the RLO1 length error for an oversized packed part.
        // The general ReadSource reports a cap violation as corrupt.
        bounded.packs = null;
        const bytes = bounded.get(self.allocator, address, null) catch |err| switch (err) {
            error.NotFound => in_pack: {
                const packs = self.read_source.packs orelse return err;
                const loc = packs.lookup(address) orelse return err;
                if (loc.len > bounded.options.max_blob_bytes) return error.InvalidObjectLength;
                break :in_pack try arena.pack.Pack.readBlob(self.allocator, bounded.io, bounded.dir, loc, address);
            },
            else => return err,
        };
        defer self.allocator.free(bytes);
        if (bytes.len > buffer.len) return error.InvalidObjectLength;
        @memcpy(buffer[0..bytes.len], bytes);
        return bytes.len;
    }
};

/// The slice contains only authenticated bytes and is valid until the callback
/// returns. Any callback error, including cancellation, stops further fetches.
pub const Visitor = struct {
    context: *anyopaque,
    visitFn: *const fn (*anyopaque, u64, []const u8) anyerror!void,
};

pub fn readRoot(source: Source, root: Hash) !Header {
    var raw: [max_page_bytes]u8 = undefined;
    const page = try decode(try source.readVerified(root, &raw), null);
    return page.header;
}

/// Visit [start,end), clamping end to EOF. A null end means EOF. Returns the
/// logical object length. A later failure is reported after any earlier
/// verified chunks. Only one part and the intersecting page stack are retained.
pub fn visitRange(allocator: std.mem.Allocator, source: Source, root: Hash, start: u64, end: ?u64, visitor: Visitor) !u64 {
    if (end) |limit| if (start > limit) return error.InvalidRange;
    var raw: [max_page_bytes]u8 = undefined;
    const page = try decode(try source.readVerified(root, &raw), null);
    const length = page.header.length;
    if (start > length) return error.InvalidRange;
    const limit = @min(end orelse length, length);
    if (start == limit) return length;
    const part = try allocator.alloc(u8, @intCast(@min(page.header.part_size, length)));
    defer allocator.free(part);
    const walk: Walker = .{ .source = source, .visitor = visitor, .part = part };
    try walk.visit(page, 0, start, limit);
    return length;
}

const Walker = struct {
    source: Source,
    visitor: Visitor,
    part: []u8,

    /// lo and hi are relative to the page and describe a nonempty interval.
    fn visit(self: Walker, page: Page, offset: u64, lo: u64, hi: u64) anyerror!void {
        const span = page.child_span;
        const first: usize = @intCast(lo / span);
        const last: usize = @intCast((hi - 1) / span);
        for (first..last + 1) |index| {
            // Validated count and interval imply base < hi <= page length.
            const base = @as(u64, index) * span;
            const child_len = @min(page.header.length - base, span);
            const child_lo = @max(lo, base) - base;
            const child_hi = @min(child_len, hi - base);
            const address = page.children[index];
            if (page.header.level == 0) {
                const bytes = try self.source.readVerified(address, self.part[0..@intCast(child_len)]);
                if (bytes.len != child_len) return error.InvalidObjectLength;
                try self.visitor.visitFn(self.visitor.context, offset + base + child_lo, bytes[@intCast(child_lo)..@intCast(child_hi)]);
            } else {
                var raw: [max_page_bytes]u8 = undefined;
                const child = try decode(try self.source.readVerified(address, &raw), .{
                    .level = page.header.level - 1,
                    .part_size = page.header.part_size,
                    .length = child_len,
                });
                try self.visit(child, offset + base, child_lo, child_hi);
            }
        }
    }
};

const testing = std.testing;

const TestSource = struct {
    const Object = struct { address: Hash, bytes: []const u8 };

    objects: []const Object,
    reads: usize = 0,

    fn source(self: *TestSource) Source {
        return .{ .context = self, .readFn = read };
    }

    fn read(context: *anyopaque, address: Hash, buffer: []u8) !usize {
        const self: *TestSource = @ptrCast(@alignCast(context));
        self.reads += 1;
        for (self.objects) |entry| {
            if (!std.mem.eql(u8, &entry.address, &address)) continue;
            if (entry.bytes.len > buffer.len) return error.InvalidObjectLength;
            @memcpy(buffer[0..entry.bytes.len], entry.bytes);
            return entry.bytes.len;
        }
        return error.NotFound;
    }
};

const TestVisitor = struct {
    offset: u64 = 0,
    bytes: [8]u8 = undefined,
    len: usize = 0,
    chunks: usize = 0,
    cancel: bool = false,

    fn visitor(self: *TestVisitor) Visitor {
        return .{ .context = self, .visitFn = visit };
    }

    fn visit(context: *anyopaque, offset: u64, bytes: []const u8) !void {
        const self: *TestVisitor = @ptrCast(@alignCast(context));
        self.chunks += 1;
        if (self.cancel) return error.Canceled;
        try testing.expectEqual(self.offset + self.len, offset);
        if (self.len + bytes.len > self.bytes.len) return error.TestUnexpectedResult;
        @memcpy(self.bytes[self.len..][0..bytes.len], bytes);
        self.len += bytes.len;
    }
};

test "RLO1 encodes the exact big-endian layout and checks the right edge" {
    const child = arena.blake3Multihash("x");
    var buffer: [max_page_bytes]u8 = undefined;
    const header: Header = .{ .level = 0, .part_size = min_part_size, .length = 1 };
    const raw = try encode(&buffer, header, &.{child}, .root);
    try testing.expectEqualSlices(u8, "RLO1\x00\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x01", raw[0..header_bytes]);
    try testing.expectEqualSlices(u8, &child, raw[header_bytes..]);
    try testing.expectEqualSlices(Hash, &.{child}, (try decode(raw, null)).children);
    try testing.expectError(error.BufferTooSmall, encode(buffer[0..header_bytes], header, &.{child}, .root));

    const right_edge: Header = .{ .level = 1, .part_size = min_part_size, .length = 1 };
    try testing.expectError(error.InvalidPage, encode(&buffer, right_edge, &.{child}, .root));
    const edge_raw = try encode(&buffer, right_edge, &.{child}, .nonroot);
    try testing.expectError(error.InvalidPage, decode(edge_raw, null));
    try testing.expectError(error.InvalidPage, decode(edge_raw, header));
    try testing.expectEqual(right_edge, (try decode(edge_raw, right_edge)).header);

    const boundary = min_part_size * fanout;
    const full_children = [_]Hash{child} ** fanout;
    const full_page = try encode(&buffer, .{ .level = 0, .part_size = min_part_size, .length = boundary }, &full_children, .root);
    try testing.expectEqual(@as(usize, fanout), (try decode(full_page, null)).children.len);
    try testing.expectEqual(@as(u8, 1), try rootLevel(min_part_size, boundary + 1));
}

test "RLO1 rejects malformed headers, counts, addresses and sizes" {
    const child = arena.blake3Multihash("x");
    var buffer: [max_page_bytes]u8 = undefined;
    const header: Header = .{ .level = 0, .part_size = min_part_size, .length = 1 };
    const raw = try encode(&buffer, header, &.{child}, .root);
    for (0..raw.len) |len| try testing.expectError(error.InvalidPage, decode(raw[0..len], null));
    try testing.expectError(error.InvalidPage, decode(buffer[0 .. raw.len + 1], null));
    buffer[0] = 'X';
    try testing.expectError(error.InvalidPage, decode(raw, null));
    buffer[0] = 'R';
    buffer[4] = 255;
    try testing.expectError(error.InvalidPage, decode(raw, null));
    buffer[4] = 0;
    buffer[8] = 1;
    try testing.expectError(error.InvalidPartSize, decode(raw, null));
    buffer[8] = 0;
    buffer[18] = fanout + 1;
    try testing.expectError(error.InvalidPage, decode(raw, null));
    buffer[18] = 1;
    buffer[header_bytes + 1] = 31;
    try testing.expectError(error.InvalidAddress, decode(raw, null));
    try testing.expectError(error.InvalidAddress, encode(&buffer, header, &.{@splat(0)}, .root));
    try testing.expectError(error.InvalidPartSize, rootLevel(max_part_size * 2, 1));
    try testing.expectError(error.InvalidPartSize, rootLevel(min_part_size / 2, 1));
}

test "RLO1 accepts an empty root and rejects inverted or beyond-EOF ranges" {
    var buffer: [max_page_bytes]u8 = undefined;
    const header: Header = .{ .level = 0, .part_size = min_part_size, .length = 0 };
    const raw = try encode(&buffer, header, &.{}, .root);
    const root = arena.blake3Multihash(raw);
    var source: TestSource = .{ .objects = &.{.{ .address = root, .bytes = raw }} };
    var visitor: TestVisitor = .{};
    try testing.expectEqual(header, try readRoot(source.source(), root));
    try testing.expectEqual(@as(u64, 0), try visitRange(testing.failing_allocator, source.source(), root, 0, 100, visitor.visitor()));
    try testing.expectEqual(@as(usize, 0), visitor.chunks);
    try testing.expectEqual(@as(usize, 2), source.reads);
    try testing.expectError(error.InvalidRange, visitRange(testing.failing_allocator, source.source(), root, 1, 0, visitor.visitor()));
    try testing.expectEqual(@as(usize, 2), source.reads);
    try testing.expectError(error.InvalidRange, visitRange(testing.failing_allocator, source.source(), root, 1, 1, visitor.visitor()));
    try testing.expectEqual(@as(usize, 3), source.reads);
    try testing.expectError(error.InvalidPage, decode(raw, header));
    try testing.expectError(error.InvalidPage, encode(&buffer, header, &.{}, .nonroot));
}

test "RLO1 seeks across part boundaries above 4 GiB and cancels immediately" {
    const prefix: u64 = 1 << 32;
    const content = "a" ** min_part_size;
    const a = arena.blake3Multihash(content);
    const b = arena.blake3Multihash("z");
    const absent = arena.blake3Multihash("absent");
    const edge_header: Header = .{ .level = 0, .part_size = min_part_size, .length = min_part_size + 1 };
    var edge_buffer: [max_page_bytes]u8 = undefined;
    const edge = try encode(&edge_buffer, edge_header, &.{ a, b }, .nonroot);
    const edge_hash = arena.blake3Multihash(edge);
    var right_buffer: [max_page_bytes]u8 = undefined;
    const right = try encode(&right_buffer, .{ .level = 1, .part_size = min_part_size, .length = edge_header.length }, &.{edge_hash}, .nonroot);
    const right_hash = arena.blake3Multihash(right);
    const header: Header = .{ .level = 2, .part_size = min_part_size, .length = prefix + edge_header.length };
    var root_buffer: [max_page_bytes]u8 = undefined;
    const top = try encode(&root_buffer, header, &(([_]Hash{absent} ** 64) ++ .{right_hash}), .root);
    const root = arena.blake3Multihash(top);
    var source: TestSource = .{ .objects = &.{
        .{ .address = root, .bytes = top },
        .{ .address = right_hash, .bytes = right },
        .{ .address = edge_hash, .bytes = edge },
        .{ .address = a, .bytes = content },
        .{ .address = b, .bytes = "z" },
    } };
    const start = prefix + min_part_size - 2;
    var visitor: TestVisitor = .{ .offset = start };
    try testing.expectEqual(header.length, try visitRange(testing.allocator, source.source(), root, start, std.math.maxInt(u64), visitor.visitor()));
    try testing.expectEqualSlices(u8, "aaz", visitor.bytes[0..visitor.len]);
    try testing.expectEqual(@as(usize, 5), source.reads);
    try testing.expectEqual(@as(usize, 2), visitor.chunks);

    source.reads = 0;
    visitor = .{ .cancel = true };
    try testing.expectError(error.Canceled, visitRange(testing.allocator, source.source(), root, start, null, visitor.visitor()));
    try testing.expectEqual(@as(usize, 4), source.reads);
    try testing.expectEqual(@as(usize, 1), visitor.chunks);

    source.reads = 0;
    visitor = .{};
    try testing.expectEqual(header.length, try visitRange(testing.failing_allocator, source.source(), root, header.length, null, visitor.visitor()));
    try testing.expectEqual(@as(usize, 1), source.reads);
    try testing.expectEqual(@as(usize, 0), visitor.chunks);
}

test "RLO1 rejects missing, unrelated and wrong-length parts before delivery" {
    const short = arena.blake3Multihash("x");
    const unrelated = arena.blake3Multihash("y");
    const long = arena.blake3Multihash("xxx");
    const header: Header = .{ .level = 0, .part_size = min_part_size, .length = 2 };
    for ([_]struct { child: Hash, bytes: ?[]const u8, expected: anyerror }{
        .{ .child = short, .bytes = null, .expected = error.NotFound },
        .{ .child = unrelated, .bytes = "xx", .expected = error.AddressMismatch },
        .{ .child = short, .bytes = "x", .expected = error.InvalidObjectLength },
        .{ .child = long, .bytes = "xxx", .expected = error.InvalidObjectLength },
    }) |example| {
        var buffer: [max_page_bytes]u8 = undefined;
        const raw = try encode(&buffer, header, &.{example.child}, .root);
        const root = arena.blake3Multihash(raw);
        var source: TestSource = .{ .objects = &.{
            .{ .address = root, .bytes = raw },
            .{ .address = example.child, .bytes = example.bytes orelse "" },
        } };
        if (example.bytes == null) source.objects = source.objects[0..1];
        var visitor: TestVisitor = .{};
        try testing.expectError(example.expected, visitRange(testing.allocator, source.source(), root, 0, null, visitor.visitor()));
        try testing.expectEqual(@as(usize, 0), visitor.chunks);
    }
}

test "RLO1 checks the addressed child page against its parent declaration" {
    const leaf = arena.blake3Multihash("x");
    const inactive = arena.blake3Multihash("absent");
    const full_len = min_part_size * fanout;
    const root_header: Header = .{ .level = 1, .part_size = min_part_size, .length = full_len + 1 };
    for ([_]Header{
        .{ .level = 0, .part_size = min_part_size, .length = 2 },
        .{ .level = 0, .part_size = min_part_size * 2, .length = 1 },
        .{ .level = 1, .part_size = min_part_size, .length = 1 },
    }) |bad| {
        var root_buffer: [max_page_bytes]u8 = undefined;
        var child_buffer: [max_page_bytes]u8 = undefined;
        const child = try encode(&child_buffer, bad, &.{leaf}, .nonroot);
        const child_hash = arena.blake3Multihash(child);
        const raw = try encode(&root_buffer, root_header, &.{ inactive, child_hash }, .root);
        const root = arena.blake3Multihash(raw);
        var source: TestSource = .{ .objects = &.{
            .{ .address = root, .bytes = raw },
            .{ .address = child_hash, .bytes = child },
        } };
        var visitor: TestVisitor = .{};
        try testing.expectError(error.InvalidPage, visitRange(testing.allocator, source.source(), root, full_len, null, visitor.visitor()));
        try testing.expectEqual(@as(usize, 2), source.reads);
        try testing.expectEqual(@as(usize, 0), visitor.chunks);
        source.objects = source.objects[0..1];
        try testing.expectError(error.NotFound, visitRange(testing.allocator, source.source(), root, full_len, null, visitor.visitor()));
    }
}

test "RLO1 can address the final byte of a maximum u64 object" {
    const length = std.math.maxInt(u64);
    const level = try rootLevel(min_part_size, length);
    try testing.expectEqual(@as(u8, 7), level);
    const inactive = arena.blake3Multihash("absent");
    const content = "s" ** (min_part_size - 1);
    var address = arena.blake3Multihash(content);
    var buffers: [8][max_page_bytes]u8 = undefined;
    var objects: [9]TestSource.Object = undefined;
    objects[0] = .{ .address = address, .bytes = content };
    for (0..level + 1) |depth| {
        const span = @as(u64, min_part_size) << @intCast(7 * depth);
        const capacity = @as(u128, span) * fanout;
        const header: Header = .{
            .level = @intCast(depth),
            .part_size = min_part_size,
            .length = @intCast(@as(u128, length) % capacity),
        };
        var children = [_]Hash{inactive} ** fanout;
        const count: usize = @intCast(childCount(header.length, span));
        children[count - 1] = address;
        const page = try encode(&buffers[depth], header, children[0..count], if (depth == level) .root else .nonroot);
        address = arena.blake3Multihash(page);
        objects[depth + 1] = .{ .address = address, .bytes = page };
    }
    var source: TestSource = .{ .objects = &objects };
    var visitor: TestVisitor = .{ .offset = length - 1 };
    try testing.expectEqual(@as(u64, length), try visitRange(testing.allocator, source.source(), address, length - 1, length, visitor.visitor()));
    try testing.expectEqualSlices(u8, "s", visitor.bytes[0..visitor.len]);
    try testing.expectEqual(objects.len, source.reads);
}

test "RLO1 reads an arena root across packed and chunked parts" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const uuid = [_]u8{1} ** 16;
    var store = try arena.Arena.open(testing.allocator, testing.io, tmp.dir, "arena", .{ .sync = false, .store_id = uuid, .pack = true });
    defer store.close();
    try store.beginGroup();
    const packed_part = try store.put("a" ** min_part_size);
    try store.commitGroup();
    try testing.expect(store.packedLoc(packed_part) != null);
    const last_part = try store.putChunked("xyz");
    var raw: [max_page_bytes]u8 = undefined;
    const header: Header = .{ .level = 0, .part_size = min_part_size, .length = min_part_size + 3 };
    const root = try store.put(try encode(&raw, header, &.{ packed_part, last_part }, .root));
    const missing_root = try store.put(try encode(&raw, header, &.{ packed_part, arena.blake3Multihash("absent") }, .root));
    var retained = try store.retainReader(uuid);
    defer retained.release();
    var adapter = ArenaSource.init(testing.allocator, retained.source);
    var overflow_adapter = ArenaSource.init(testing.failing_allocator, retained.source);
    var too_small: [min_part_size - 1]u8 = undefined;
    const overflow_source = overflow_adapter.source();
    try testing.expectError(error.InvalidObjectLength, overflow_source.readFn(overflow_source.context, packed_part, &too_small));
    try testing.expectError(error.Corrupt, overflow_source.readFn(overflow_source.context, root, too_small[0 .. header_bytes - 1]));

    const start = min_part_size - 2;
    var visitor: TestVisitor = .{ .offset = start };
    try testing.expectEqual(header.length, try visitRange(testing.allocator, adapter.source(), root, start, null, visitor.visitor()));
    try testing.expectEqualSlices(u8, "aaxyz", visitor.bytes[0..visitor.len]);
    visitor = .{ .offset = start };
    try testing.expectError(error.NotFound, visitRange(testing.allocator, adapter.source(), missing_root, start, null, visitor.visitor()));
    try testing.expectEqualSlices(u8, "aa", visitor.bytes[0..visitor.len]);
    try testing.expectEqual(@as(usize, 1), visitor.chunks);
}
