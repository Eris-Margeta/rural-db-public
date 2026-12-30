//! Private escrow format for verified transaction retention.
//! Packed payload bytes precede the index levels in leaf-to-root order. Each
//! fixed-size page has zero padding. Branches contain the greatest key and
//! digest of each child. The trusted seal determines all offsets and row counts.
const std = @import("std");
const retention = @import("transaction_retention.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Blake3 = std.crypto.hash.Blake3;

pub const Seal = [128]u8;
pub const Location = struct { offset: u64, len: u64 };

const magic = "RURALIX1";
const Header = [32]u8;
const Digest = [Blake3.digest_length]u8;
const key_size = @sizeOf(retention.Hash);
const fanout_bits = 7;
const fanout = 1 << fanout_bits;
const leaf_row_size = key_size + 16;
const branch_row_size = key_size + @sizeOf(Digest);
const Page = [fanout * branch_row_size]u8;
const max_levels = (@bitSizeOf(u64) + fanout_bits - 1) / fanout_bits;
const payload_window = 64 * 1024;
const multihash_prefix = [2]u8{ 0x1e, 0x20 };

const Address = struct {
    offset: u64,
    rows: usize,
    level: usize,
};

const Layout = struct {
    header: Header,
    size: u64,
    level_count: usize,
    levels: [max_levels]Level,

    const Level = struct { start: u64, entries: u64, pages: u64 };

    fn init(limits: retention.Limits) !Layout {
        var result: Layout = .{
            .header = undefined,
            .size = limits.bytes,
            .level_count = 0,
            .levels = undefined,
        };
        var entries = limits.objects;
        while (true) {
            // Even an empty snapshot has an authenticated root leaf.
            const pages = @max(1, entries / fanout + @intFromBool(entries % fanout != 0));
            result.levels[result.level_count] = .{ .start = result.size, .entries = entries, .pages = pages };
            result.level_count += 1;
            result.size = try std.math.add(u64, result.size, try std.math.mul(u64, pages, @sizeOf(Page)));
            if (pages == 1) break;
            entries = pages;
        }
        if (result.size > std.math.maxInt(i64)) return error.Overflow;

        result.header[0..8].* = magic.*;
        std.mem.writeInt(u64, result.header[8..16], limits.objects, .little);
        std.mem.writeInt(u64, result.header[16..24], limits.bytes, .little);
        std.mem.writeInt(u64, result.header[24..32], result.size, .little);
        return result;
    }

    fn address(self: *const Layout, level: usize, number: u64) Address {
        const info = self.levels[level];
        std.debug.assert(number < info.pages);
        return .{
            .offset = info.start + number * @sizeOf(Page),
            .rows = @intCast(@min(fanout, info.entries - number * fanout)),
            .level = level,
        };
    }

    fn pageIndex(self: *const Layout, offset: u64) u64 {
        return (offset - self.levels[0].start) / @sizeOf(Page);
    }
};

fn decode(seal: *const Seal) !Layout {
    if (!std.mem.eql(u8, seal[0..8], magic) or
        !std.mem.allEqual(u8, seal[@sizeOf(Header) + @sizeOf(Digest) ..], 0)) return error.Corrupt;
    const layout = Layout.init(limitsFromHeader(seal[0..@sizeOf(Header)])) catch return error.Corrupt;
    if (!std.mem.eql(u8, &layout.header, seal[0..@sizeOf(Header)])) return error.Corrupt;
    return layout;
}

fn limitsFromHeader(header: *const Header) retention.Limits {
    return .{
        .objects = std.mem.readInt(u64, header[8..16], .little),
        .bytes = std.mem.readInt(u64, header[16..24], .little),
    };
}

fn rootDigest(seal: *const Seal) Digest {
    return seal[@sizeOf(Header)..][0..@sizeOf(Digest)].*;
}

pub fn stats(seal: Seal) !retention.Limits {
    const layout = try decode(&seal);
    return limitsFromHeader(&layout.header);
}

fn pageDigest(layout: *const Layout, address: Address, page: *const Page) Digest {
    var coordinate: [9]u8 = undefined;
    std.mem.writeInt(u64, coordinate[0..8], address.offset, .little);
    coordinate[8] = @intCast(address.level);
    var digest: Digest = undefined;
    var hash = Blake3.init(.{});
    hash.update(&layout.header);
    hash.update(&coordinate);
    hash.update(page);
    hash.final(&digest);
    return digest;
}

fn readPage(io: Io, file: Io.File, address: Address, page: *Page) !void {
    if (try file.readPositionalAll(io, page, address.offset) != page.len) return error.Corrupt;
}

fn authenticate(io: Io, file: Io.File, layout: *const Layout, address: Address, expected: Digest, page: *Page) !void {
    try readPage(io, file, address, page);
    if (!std.mem.eql(u8, &pageDigest(layout, address, page), &expected)) return error.Corrupt;
}

fn rowSize(level: usize) usize {
    return if (level == 0) leaf_row_size else branch_row_size;
}

fn keyAt(page: *const Page, width: usize, index: usize) retention.Hash {
    return page[index * width ..][0..key_size].*;
}

fn writeLeafRow(page: *Page, index: usize, hash: retention.Hash, loc: Location) void {
    const row = page[index * leaf_row_size ..][0..leaf_row_size];
    row[0..key_size].* = hash;
    std.mem.writeInt(u64, row[key_size..][0..8], loc.offset, .little);
    std.mem.writeInt(u64, row[key_size + 8 ..][0..8], loc.len, .little);
}

fn readLeafLocation(page: *const Page, index: usize) Location {
    const row = page[index * leaf_row_size ..][0..leaf_row_size];
    return .{
        .offset = std.mem.readInt(u64, row[key_size..][0..8], .little),
        .len = std.mem.readInt(u64, row[key_size + 8 ..][0..8], .little),
    };
}

fn checkOrder(previous: ?retention.Hash, hash: retention.Hash) !void {
    if (previous) |key| if (std.mem.order(u8, &key, &hash) != .lt) return error.Corrupt;
}

fn checkObjectHash(hasher: *Blake3, expected: retention.Hash) !void {
    var actual: retention.Hash = undefined;
    actual[0..2].* = multihash_prefix;
    hasher.final(actual[2..]);
    if (!std.mem.eql(u8, &actual, &expected)) return error.Corrupt;
}

fn erasePayload(a: Allocator, buffer: []u8) void {
    std.crypto.secureZero(u8, buffer);
    // Release the cleared bytes without the debug poison in Allocator.free.
    a.rawFree(buffer, .of(u8), @returnAddress());
}

fn writePayload(a: Allocator, io: Io, file: Io.File, snapshot: *const retention.Snapshot) !void {
    const buffer = try a.alloc(u8, payload_window);
    defer erasePayload(a, buffer);
    var offset: u64 = 0;
    var buffered: usize = 0;
    for (0..@as(usize, @intCast(snapshot.stats().objects))) |i| {
        const bytes = snapshot.at(i).?.bytes;
        if (bytes.len > buffer.len - buffered) {
            try file.writePositionalAll(io, buffer[0..buffered], offset);
            offset += buffered;
            buffered = 0;
        }
        if (bytes.len >= buffer.len) {
            try file.writePositionalAll(io, bytes, offset);
            offset += bytes.len;
        } else {
            @memcpy(buffer[buffered..][0..bytes.len], bytes);
            buffered += bytes.len;
        }
    }
    try file.writePositionalAll(io, buffer[0..buffered], offset);
}

// Completed pages feed their in-memory digest to the next level. The seal
// derives from the input even if a write to the escrow file is corrupted.
const IndexWriter = struct {
    io: Io,
    file: Io.File,
    layout: *const Layout,
    levels: []Pending,
    root: ?Digest = null,

    const Pending = struct {
        page: Page = @splat(0),
        rows: usize = 0,
        number: u64 = 0,
    };

    fn init(a: Allocator, io: Io, file: Io.File, layout: *const Layout) !IndexWriter {
        const levels = try a.alloc(Pending, layout.level_count);
        @memset(levels, .{});
        return .{ .io = io, .file = file, .layout = layout, .levels = levels };
    }

    fn append(self: *IndexWriter, hash: retention.Hash, loc: Location) !void {
        const leaf = &self.levels[0];
        writeLeafRow(&leaf.page, leaf.rows, hash, loc);
        var level: usize = 0;
        while (true) : (level += 1) {
            const node = &self.levels[level];
            const address = self.layout.address(level, node.number);
            node.rows += 1;
            if (node.rows < address.rows) return;
            try self.file.writePositionalAll(self.io, &node.page, address.offset);
            const digest = pageDigest(self.layout, address, &node.page);
            if (level + 1 == self.levels.len) {
                self.root = digest;
                return;
            }
            const parent = &self.levels[level + 1];
            const row = parent.page[parent.rows * branch_row_size ..][0..branch_row_size];
            row[0..key_size].* = keyAt(&node.page, rowSize(level), node.rows - 1);
            row[key_size..].* = digest;
            node.page = @splat(0);
            node.rows = 0;
            node.number += 1;
        }
    }

    fn finish(self: *IndexWriter) !Seal {
        if (self.layout.levels[0].entries == 0) {
            const address = self.layout.address(0, 0);
            const page = &self.levels[0].page;
            try self.file.writePositionalAll(self.io, page, address.offset);
            self.root = pageDigest(self.layout, address, page);
        }
        var seal: Seal = @splat(0);
        seal[0..@sizeOf(Header)].* = self.layout.header;
        seal[@sizeOf(Header)..][0..@sizeOf(Digest)].* = self.root orelse return error.Corrupt;
        return seal;
    }
};

/// The caller supplies an empty, readable and writable file it controls.
pub fn build(a: Allocator, io: Io, file: Io.File, snapshot: *const retention.Snapshot) !Seal {
    if (try file.length(io) != 0) return error.Corrupt;
    const limits = snapshot.stats();
    const layout = try Layout.init(limits);
    try writePayload(a, io, file, snapshot);
    const seal = blk: {
        var writer = try IndexWriter.init(a, io, file, &layout);
        defer a.free(writer.levels);
        var offset: u64 = 0;
        for (0..@as(usize, @intCast(limits.objects))) |i| {
            const record = snapshot.at(i).?;
            try writer.append(record.hash, .{ .offset = offset, .len = record.bytes.len });
            offset += record.bytes.len;
        }
        break :blk try writer.finish();
    };
    try verify(a, io, file, snapshot, seal);
    return seal;
}

/// Consume the declared number of distinct, sorted records and their payloads.
/// The caller checks source EOF and owns the empty, readable and writable file.
pub fn buildStream(a: Allocator, io: Io, file: Io.File, limits: retention.Limits, source: anytype) !Seal {
    if (try file.length(io) != 0) return error.Corrupt;
    const layout = try Layout.init(limits);
    const buffer = try a.alloc(u8, payload_window);
    defer erasePayload(a, buffer);
    var writer = try IndexWriter.init(a, io, file, &layout);
    defer a.free(writer.levels);
    var previous: ?retention.Hash = null;
    var payload_offset: u64 = 0;
    var buffered: usize = 0;
    var count: u64 = 0;
    while (count < limits.objects) : (count += 1) {
        const record = try source.nextRecord();
        try checkOrder(previous, record.hash);
        if (record.len > limits.bytes - payload_offset) return error.Corrupt;
        const loc: Location = .{ .offset = payload_offset, .len = record.len };
        var hasher = Blake3.init(.{});
        var remaining = record.len;
        while (remaining != 0) {
            const n: usize = @intCast(@min(buffer.len - buffered, remaining));
            const chunk = try source.readChunk(n);
            if (chunk.len != n) return error.Corrupt;
            hasher.update(chunk);
            // A whole window can be written directly from the borrowed source.
            if (n == buffer.len) {
                try file.writePositionalAll(io, chunk, payload_offset);
            } else {
                @memcpy(buffer[buffered..][0..n], chunk);
                buffered += n;
                if (buffered == buffer.len) {
                    try file.writePositionalAll(io, buffer, payload_offset + n - buffered);
                    buffered = 0;
                }
            }
            remaining -= n;
            payload_offset += n;
        }
        try checkObjectHash(&hasher, record.hash);
        try writer.append(record.hash, loc);
        previous = record.hash;
    }
    if (payload_offset != limits.bytes) return error.Corrupt;
    if (buffered != 0) try file.writePositionalAll(io, buffer[0..buffered], payload_offset - buffered);
    return writer.finish();
}

const DiskVerifier = struct {
    io: Io,
    file: Io.File,
    snapshot: ?*const retention.Snapshot,
    pages: []Page,
    buffer: []u8,
    payload_size: u64,
    read_offset: u64 = 0,
    available: []const u8 = &.{},

    fn verifyObject(self: *DiskVerifier, key: retention.Hash, loc: Location, ordinal: u64) !void {
        var expected: ?[]const u8 = null;
        if (self.snapshot) |snapshot| {
            const record = snapshot.at(@intCast(ordinal)) orelse return error.Corrupt;
            if (!std.mem.eql(u8, &key, &record.hash) or loc.len != record.bytes.len) return error.Corrupt;
            expected = record.bytes;
        }
        var hasher: Blake3 = undefined;
        if (expected == null) hasher = Blake3.init(.{});
        var remaining = loc.len;
        while (remaining != 0) {
            if (self.available.len == 0) {
                const n: usize = @intCast(@min(self.buffer.len, self.payload_size - self.read_offset));
                if (n == 0 or try self.file.readPositionalAll(self.io, self.buffer[0..n], self.read_offset) != n) return error.Corrupt;
                self.available = self.buffer[0..n];
                self.read_offset += n;
            }
            const n: usize = @intCast(@min(self.available.len, remaining));
            if (expected) |bytes| {
                if (!std.mem.eql(u8, self.available[0..n], bytes[0..n])) return error.Corrupt;
                expected = bytes[n..];
            } else {
                hasher.update(self.available[0..n]);
            }
            self.available = self.available[n..];
            remaining -= n;
        }
        if (expected == null) try checkObjectHash(&hasher, key);
    }
};

const Verifier = struct {
    layout: *const Layout,
    source: union(enum) { disk: DiskVerifier, memory: []const Page },
    limits: retention.Limits,
    payload_offset: u64 = 0,
    count: u64 = 0,
    previous: ?retention.Hash = null,

    fn verify(self: *Verifier, root: Digest) !void {
        _ = try self.verifyPage(self.layout.level_count - 1, 0, root);
        if (self.payload_offset != self.limits.bytes or self.count != self.limits.objects) return error.Corrupt;
    }

    fn verifyPage(self: *Verifier, level: usize, number: u64, expected: Digest) !?retention.Hash {
        const address = self.layout.address(level, number);
        const page: *const Page = switch (self.source) {
            .memory => |pages| blk: {
                const page = &pages[@intCast(self.layout.pageIndex(address.offset))];
                if (!std.mem.eql(u8, &pageDigest(self.layout, address, page), &expected)) return error.Corrupt;
                break :blk page;
            },
            .disk => |*disk| blk: {
                const page = &disk.pages[level];
                try authenticate(disk.io, disk.file, self.layout, address, expected, page);
                break :blk page;
            },
        };
        const width = rowSize(level);
        if (!std.mem.allEqual(u8, page[address.rows * width ..], 0)) return error.Corrupt;
        for (0..address.rows) |i| {
            const key = keyAt(page, width, i);
            const entry = number * fanout + i;
            if (level == 0) {
                const loc = readLeafLocation(page, i);
                try checkOrder(self.previous, key);
                if (!std.mem.eql(u8, key[0..2], &multihash_prefix) or
                    loc.offset != self.payload_offset or loc.len > self.limits.bytes - loc.offset) return error.Corrupt;
                switch (self.source) {
                    .memory => {},
                    .disk => |*disk| try disk.verifyObject(key, loc, entry),
                }
                self.previous = key;
                self.payload_offset += loc.len;
                self.count += 1;
            } else {
                const digest = page[i * branch_row_size + key_size ..][0..@sizeOf(Digest)].*;
                const last = (try self.verifyPage(level - 1, entry, digest)) orelse return error.Corrupt;
                if (!std.mem.eql(u8, &key, &last)) return error.Corrupt;
            }
        }
        return if (address.rows == 0) null else keyAt(page, width, address.rows - 1);
    }
};

/// Check every payload byte and every index page using independent positional reads.
pub fn verify(a: Allocator, io: Io, file: Io.File, snapshot: *const retention.Snapshot, seal: Seal) !void {
    try verifyFile(a, io, file, snapshot, seal);
}

/// Verify all canonical index pages and content addresses through the final descriptor.
pub fn verifyStream(a: Allocator, io: Io, file: Io.File, seal: Seal) !void {
    try verifyFile(a, io, file, null, seal);
}

fn verifyFile(a: Allocator, io: Io, file: Io.File, snapshot: ?*const retention.Snapshot, seal: Seal) !void {
    const layout = try decode(&seal);
    const limits = limitsFromHeader(&layout.header);
    if (snapshot) |expected| if (!std.meta.eql(limits, expected.stats())) return error.Corrupt;
    if (try file.length(io) != layout.size) return error.Corrupt;
    const pages = try a.alloc(Page, layout.level_count);
    defer a.free(pages);
    const buffer = try a.alloc(u8, payload_window);
    defer erasePayload(a, buffer);
    var verifier: Verifier = .{
        .layout = &layout,
        .limits = limits,
        .source = .{ .disk = .{
            .io = io,
            .file = file,
            .snapshot = snapshot,
            .pages = pages,
            .buffer = buffer,
            .payload_size = limits.bytes,
        } },
    };
    try verifier.verify(rootDigest(&seal));
    if (try file.length(io) != layout.size) return error.Corrupt;
}

/// A small, immutable copy of the complete authenticated index. Payload bytes
/// stay in the escrow file and must be verified by their consumer.
pub const PackedIndex = struct {
    pages: []const Page,
    objects: usize,

    const max_pages = 32;

    /// Return null when the index is too large to cache in full.
    pub fn load(a: Allocator, io: Io, file: Io.File, seal: Seal) !?PackedIndex {
        const layout = try decode(&seal);
        const limits = limitsFromHeader(&layout.header);
        const count = layout.pageIndex(layout.size);
        if (count > max_pages) return null;
        if (try file.length(io) != layout.size) return error.Corrupt;
        const pages = try a.alloc(Page, @intCast(count));
        errdefer a.free(pages);
        const suffix = std.mem.sliceAsBytes(pages);
        if (try file.readPositionalAll(io, suffix, limits.bytes) != suffix.len) return error.Corrupt;
        var verifier: Verifier = .{ .layout = &layout, .limits = limits, .source = .{ .memory = pages } };
        try verifier.verify(rootDigest(&seal));
        if (try file.length(io) != layout.size) return error.Corrupt;
        return .{ .pages = pages, .objects = @intCast(limits.objects) };
    }

    pub fn deinit(self: *PackedIndex, a: Allocator) void {
        a.free(self.pages);
        self.* = undefined;
    }

    pub fn at(self: *const PackedIndex, position: usize) Location {
        std.debug.assert(position < self.objects);
        return readLeafLocation(&self.pages[position / fanout], position % fanout);
    }

    pub fn hashAt(self: *const PackedIndex, position: usize) retention.Hash {
        std.debug.assert(position < self.objects);
        return keyAt(&self.pages[position / fanout], leaf_row_size, position % fanout);
    }

    pub fn locate(self: *const PackedIndex, hash: retention.Hash, ordinal: *u64) ?Location {
        var left: usize = 0;
        var right = self.objects;
        while (left < right) {
            const mid = left + (right - left) / 2;
            switch (std.mem.order(u8, &self.hashAt(mid), &hash)) {
                .lt => left = mid + 1,
                .gt => right = mid,
                .eq => {
                    ordinal.* = mid;
                    return self.at(mid);
                },
            }
        }
        return null;
    }
};

/// Optional per-backing cache for callers that maintain immutable custody and
/// serialize its use. A cache entry becomes valid only after authentication.
pub const Cache = struct {
    entries: [16]Entry = @splat(.{}),

    const Entry = struct {
        digest: ?Digest = null,
        offset: u64 = undefined,
        page: Page = undefined,
    };

    fn fetch(self: *Cache, io: Io, file: Io.File, layout: *const Layout, address: Address, expected: Digest) !*const Page {
        // Reserve one slot for the root, which every lookup visits.
        const index = layout.pageIndex(address.offset);
        const slot = if (address.level == layout.level_count - 1) self.entries.len - 1 else index % (self.entries.len - 1);
        const entry = &self.entries[slot];
        if (entry.digest) |digest| {
            if (entry.offset == address.offset and std.mem.eql(u8, &digest, &expected)) return &entry.page;
        }
        entry.digest = null;
        try authenticate(io, file, layout, address, expected, &entry.page);
        entry.offset = address.offset;
        entry.digest = expected;
        return &entry.page;
    }
};

pub fn locate(io: Io, file: Io.File, seal: Seal, hash: retention.Hash) !?Location {
    return locateWithCache(io, file, seal, hash, null, null);
}

pub fn locateCached(io: Io, file: Io.File, seal: Seal, hash: retention.Hash, cache: *Cache) !?Location {
    return locateWithCache(io, file, seal, hash, cache, null);
}

/// On a successful hit, also provide the zero-based row ordinal.
pub fn locateRankedCached(io: Io, file: Io.File, seal: Seal, hash: retention.Hash, cache: *Cache, ordinal: *u64) !?Location {
    return locateWithCache(io, file, seal, hash, cache, ordinal);
}

fn locateWithCache(io: Io, file: Io.File, seal: Seal, hash: retention.Hash, cache: ?*Cache, ordinal: ?*u64) !?Location {
    const layout = try decode(&seal);
    if (try file.length(io) != layout.size) return error.Corrupt;
    const payload_size = limitsFromHeader(&layout.header).bytes;
    var scratch: Page = undefined;
    var level = layout.level_count - 1;
    var number: u64 = 0;
    var expected = rootDigest(&seal);
    var expected_last: ?retention.Hash = null;
    while (true) {
        const address = layout.address(level, number);
        const page = if (cache) |held| try held.fetch(io, file, &layout, address, expected) else blk: {
            try authenticate(io, file, &layout, address, expected, &scratch);
            break :blk &scratch;
        };
        const width = rowSize(level);
        if (expected_last) |last| {
            if (address.rows == 0 or !std.mem.eql(u8, &keyAt(page, width, address.rows - 1), &last)) return error.Corrupt;
        }
        var left: usize = 0;
        var right = address.rows;
        while (left < right) {
            const mid = left + (right - left) / 2;
            if (std.mem.order(u8, &keyAt(page, width, mid), &hash) == .lt) left = mid + 1 else right = mid;
        }
        if (left == address.rows) return null;
        const key = keyAt(page, width, left);
        if (level == 0) {
            if (!std.mem.eql(u8, &key, &hash)) return null;
            const loc = readLeafLocation(page, left);
            if (loc.offset > payload_size or loc.len > payload_size - loc.offset) return error.Corrupt;
            if (ordinal) |out| out.* = number * fanout + left;
            return loc;
        }
        expected = page[left * branch_row_size + key_size ..][0..@sizeOf(Digest)].*;
        expected_last = key;
        number = number * fanout + left;
        level -= 1;
    }
}

const TestSource = struct {
    records: []const retention.Record,
    remaining: []const u8 = &.{},

    pub fn nextRecord(self: *TestSource) !struct { hash: retention.Hash, len: u64 } {
        if (self.remaining.len != 0) return error.UnfinishedRecord;
        if (self.records.len == 0) return error.EndOfStream;
        const record = self.records[0];
        self.records = self.records[1..];
        self.remaining = record.bytes;
        return .{ .hash = record.hash, .len = record.bytes.len };
    }

    pub fn readChunk(self: *TestSource, n: usize) ![]const u8 {
        if (n > @min(payload_window, self.remaining.len)) return error.InvalidRead;
        const chunk = self.remaining[0..n];
        self.remaining = self.remaining[n..];
        return chunk;
    }
};

test "transaction checkpoint index authenticates an empty snapshot and a zero-length object" {
    const testing = std.testing;
    const a = testing.allocator;
    const io = testing.io;
    const hash = @import("arena.zig").blake3Multihash("");
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var builder = retention.Builder.init(a, .{ .objects = 1, .bytes = 0 });
    defer builder.deinit();

    const empty = try builder.finish();
    defer empty.release();
    const empty_file = try tmp.dir.createFile(io, "empty", .{ .read = true });
    defer empty_file.close(io);
    const empty_seal = try build(a, io, empty_file, empty);
    try testing.expectEqual(retention.Limits{ .objects = 0, .bytes = 0 }, try stats(empty_seal));
    try testing.expectEqual(null, try locate(io, empty_file, empty_seal, hash));
    const empty_stream = try tmp.dir.createFile(io, "empty-stream", .{ .read = true });
    defer empty_stream.close(io);
    var source: TestSource = .{ .records = &.{} };
    try testing.expectEqual(empty_seal, try buildStream(a, io, empty_stream, empty.stats(), &source));
    try verifyStream(a, io, empty_stream, empty_seal);

    try builder.put(hash, "");
    const zero = try builder.finish();
    defer zero.release();
    const zero_file = try tmp.dir.createFile(io, "zero", .{ .read = true });
    defer zero_file.close(io);
    const zero_seal = try build(a, io, zero_file, zero);
    try testing.expectEqual(retention.Limits{ .objects = 1, .bytes = 0 }, try stats(zero_seal));
    try testing.expectEqual(Location{ .offset = 0, .len = 0 }, (try locate(io, zero_file, zero_seal, hash)).?);
    try testing.expectEqual(null, try locate(io, zero_file, zero_seal, @splat(0)));
    try testing.expectError(error.Corrupt, locate(io, zero_file, empty_seal, hash));
}

test "transaction checkpoint index reads the first and last children at every level" {
    const testing = std.testing;
    const a = testing.allocator;
    const io = testing.io;
    const arena = @import("arena.zig");
    const count = fanout * fanout + 1;
    var builder = retention.Builder.init(a, .{ .objects = count, .bytes = count * 8 });
    defer builder.deinit();
    for (0..count) |i| {
        var bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &bytes, i, .little);
        try builder.put(arena.blake3Multihash(&bytes), &bytes);
    }
    const snapshot = try builder.finish();
    defer snapshot.release();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(io, "multi", .{ .read = true });
    defer file.close(io);
    const seal = try build(a, io, file, snapshot);
    try testing.expectEqual(@as(usize, 3), (try decode(&seal)).level_count);
    try testing.expectEqual(null, try PackedIndex.load(a, io, file, seal));
    var cache: Cache = .{};
    for (0..2) |_| {
        for ([_]usize{ 0, fanout - 1, fanout, count - 2, count - 1 }) |i| {
            const object = snapshot.at(i).?;
            const expected = Location{ .offset = i * 8, .len = 8 };
            try testing.expectEqual(expected, (try locate(io, file, seal, object.hash)).?);
            var ordinal: u64 = undefined;
            try testing.expectEqual(expected, (try locateRankedCached(io, file, seal, object.hash, &cache, &ordinal)).?);
            try testing.expectEqual(@as(u64, i), ordinal);
            var actual: [8]u8 = undefined;
            try testing.expectEqual(actual.len, try file.readPositionalAll(io, &actual, expected.offset));
            try testing.expectEqualSlices(u8, object.bytes, &actual);
        }
        try testing.expectEqual(null, try locateCached(io, file, seal, arena.blake3Multihash("missing between leaf keys"), &cache));
    }
    try testing.expectEqual(null, try locate(io, file, seal, @splat(0)));
    try testing.expectEqual(null, try locate(io, file, seal, @splat(0xff)));
}

test "transaction checkpoint index rejects root, leaf, payload and file size tampering" {
    const testing = std.testing;
    const a = testing.allocator;
    const io = testing.io;
    const arena = @import("arena.zig");
    var builder = retention.Builder.init(a, .{ .objects = fanout + 1, .bytes = (fanout + 1) * 8 });
    defer builder.deinit();
    for (0..fanout + 1) |i| {
        var bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &bytes, i, .little);
        try builder.put(arena.blake3Multihash(&bytes), &bytes);
    }
    const snapshot = try builder.finish();
    defer snapshot.release();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(io, "tampered", .{ .read = true });
    defer file.close(io);
    const seal = try build(a, io, file, snapshot);
    const layout = try decode(&seal);
    const low_key = snapshot.at(0).?.hash;

    var packed_index = (try PackedIndex.load(a, io, file, seal)).?;
    defer packed_index.deinit(a);
    for ([_]usize{ 0, fanout - 1, fanout }) |i| {
        const hash = snapshot.at(i).?.hash;
        const loc: Location = .{ .offset = i * 8, .len = 8 };
        var ordinal: u64 = undefined;
        try testing.expectEqual(hash, packed_index.hashAt(i));
        try testing.expectEqual(loc, packed_index.at(i));
        try testing.expectEqual(loc, packed_index.locate(hash, &ordinal).?);
        try testing.expectEqual(@as(u64, i), ordinal);
    }
    var miss: u64 = 123;
    try testing.expectEqual(null, packed_index.locate(@splat(0xff), &miss));
    try testing.expectEqual(@as(u64, 123), miss);

    for ([_]u64{ layout.address(1, 0).offset, layout.address(0, 0).offset }) |offset| {
        var saved: [1]u8 = undefined;
        try testing.expectEqual(saved.len, try file.readPositionalAll(io, &saved, offset));
        try file.writePositionalAll(io, &.{saved[0] ^ 1}, offset);
        try testing.expectError(error.Corrupt, verify(a, io, file, snapshot, seal));
        try testing.expectError(error.Corrupt, verifyStream(a, io, file, seal));
        try testing.expectError(error.Corrupt, PackedIndex.load(a, io, file, seal));
        try testing.expectError(error.Corrupt, locate(io, file, seal, low_key));
        // A missing key routed through a corrupt page is also an error.
        try testing.expectError(error.Corrupt, locate(io, file, seal, @splat(0)));
        var cache: Cache = .{};
        try testing.expectError(error.Corrupt, locateCached(io, file, seal, low_key, &cache));
        try file.writePositionalAll(io, &saved, offset);
        try testing.expect((try locateCached(io, file, seal, low_key, &cache)) != null);
    }
    var saved: [1]u8 = undefined;
    const unvisited_leaf = layout.address(0, 1).offset;
    try testing.expectEqual(saved.len, try file.readPositionalAll(io, &saved, unvisited_leaf));
    try file.writePositionalAll(io, &.{saved[0] ^ 1}, unvisited_leaf);
    try testing.expect((try locate(io, file, seal, low_key)) != null);
    try testing.expectError(error.Corrupt, verifyStream(a, io, file, seal));
    try testing.expectError(error.Corrupt, PackedIndex.load(a, io, file, seal));
    try file.writePositionalAll(io, &saved, unvisited_leaf);
    try testing.expectEqual(saved.len, try file.readPositionalAll(io, &saved, 0));
    try file.writePositionalAll(io, &.{saved[0] ^ 1}, 0);
    try testing.expectError(error.Corrupt, verify(a, io, file, snapshot, seal));
    try testing.expectError(error.Corrupt, verifyStream(a, io, file, seal));
    // The packed index reads the suffix only, leaving payload verification to its consumer.
    var suffix = (try PackedIndex.load(a, io, file, seal)).?;
    suffix.deinit(a);
    try file.writePositionalAll(io, &saved, 0);
    try verify(a, io, file, snapshot, seal);

    try file.writePositionalAll(io, "X", layout.size);
    try testing.expectError(error.Corrupt, verify(a, io, file, snapshot, seal));
    try testing.expectError(error.Corrupt, PackedIndex.load(a, io, file, seal));
    try testing.expectError(error.Corrupt, locate(io, file, seal, low_key));
    try file.setLength(io, layout.size - 1);
    try testing.expectError(error.Corrupt, verify(a, io, file, snapshot, seal));
    try testing.expectError(error.Corrupt, locate(io, file, seal, low_key));
}

test "transaction checkpoint index checks object bounds and compares authenticated leaf rows" {
    const testing = std.testing;
    const a = testing.allocator;
    const io = testing.io;
    const arena = @import("arena.zig");
    const hash = arena.blake3Multihash("object");
    var builder = retention.Builder.init(a, .{ .objects = 1, .bytes = 6 });
    defer builder.deinit();
    try builder.put(hash, "object");
    const snapshot = try builder.finish();
    defer snapshot.release();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(io, "bounds", .{ .read = true });
    defer file.close(io);
    var seal = try build(a, io, file, snapshot);
    const layout = try decode(&seal);
    const address = layout.address(0, 0);
    var page: Page = undefined;
    try readPage(io, file, address, &page);
    std.mem.writeInt(u64, page[key_size + 8 ..][0..8], 7, .little);
    try file.writePositionalAll(io, &page, address.offset);
    seal[@sizeOf(Header)..][0..@sizeOf(Digest)].* = pageDigest(&layout, address, &page);
    try testing.expectError(error.Corrupt, locate(io, file, seal, hash));
    try testing.expectError(error.Corrupt, verify(a, io, file, snapshot, seal));
    try testing.expectError(error.Corrupt, verifyStream(a, io, file, seal));
    try testing.expectError(error.Corrupt, PackedIndex.load(a, io, file, seal));

    writeLeafRow(&page, 0, hash, .{ .offset = 0, .len = 6 });
    page[leaf_row_size] = 1;
    try file.writePositionalAll(io, &page, address.offset);
    seal[@sizeOf(Header)..][0..@sizeOf(Digest)].* = pageDigest(&layout, address, &page);
    try testing.expectError(error.Corrupt, verifyStream(a, io, file, seal));
}

test "transaction checkpoint index verifies variable-length objects from a reopened handle" {
    const testing = std.testing;
    const a = testing.allocator;
    const io = testing.io;
    const arena = @import("arena.zig");
    const large = try a.alloc(u8, 2 * payload_window + 37);
    defer a.free(large);
    for (large, 0..) |*byte, i| byte.* = @truncate(i);
    const payloads = [_][]const u8{ "", "seven!!", large, "slightly longer" };
    var builder = retention.Builder.init(a, .{ .objects = payloads.len, .bytes = 3 * payload_window });
    defer builder.deinit();
    for (payloads) |payload| try builder.put(arena.blake3Multihash(payload), payload);
    const snapshot = try builder.finish();
    defer snapshot.release();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const seal = blk: {
        const writer = try tmp.dir.createFile(io, "readonly", .{ .read = true });
        defer writer.close(io);
        break :blk try build(a, io, writer, snapshot);
    };
    const file = try tmp.dir.openFile(io, "readonly", .{});
    defer file.close(io);
    try verify(a, io, file, snapshot, seal);

    var records: [payloads.len]retention.Record = undefined;
    for (&records, 0..) |*record, i| record.* = snapshot.at(i).?;
    var source: TestSource = .{ .records = &records };
    {
        const writer = try tmp.dir.createFile(io, "stream", .{ .read = true });
        defer writer.close(io);
        try testing.expectEqual(seal, try buildStream(a, io, writer, snapshot.stats(), &source));
    }
    try testing.expectEqual(@as(usize, 0), source.records.len);
    try testing.expectEqual(@as(usize, 0), source.remaining.len);
    const streamed = try tmp.dir.openFile(io, "stream", .{});
    defer streamed.close(io);
    try verifyStream(a, io, streamed, seal);
    const size: usize = @intCast(try file.length(io));
    const expected = try a.alloc(u8, size);
    defer a.free(expected);
    const actual = try a.alloc(u8, size);
    defer a.free(actual);
    try testing.expectEqual(size, try file.readPositionalAll(io, expected, 0));
    try testing.expectEqual(size, try streamed.readPositionalAll(io, actual, 0));
    try testing.expectEqualSlices(u8, expected, actual);

    var offset: u64 = 0;
    for (0..payloads.len) |i| {
        const object = snapshot.at(i).?;
        try testing.expectEqual(Location{ .offset = offset, .len = object.bytes.len }, (try locate(io, file, seal, object.hash)).?);
        offset += object.bytes.len;
    }
}

test "transaction checkpoint stream rejects an invalid source and impossible layout" {
    const testing = std.testing;
    const a = testing.allocator;
    const io = testing.io;
    const hash = @import("arena.zig").blake3Multihash("object");
    const valid: retention.Record = .{ .hash = hash, .bytes = "object" };
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(io, "invalid", .{ .read = true });
    defer file.close(io);

    // Failed builds may already have emitted a partial index. Each refusal
    // must exercise its intended condition against an empty file.
    var source: TestSource = .{ .records = &.{.{ .hash = hash, .bytes = "Object" }} };
    try testing.expectError(error.Corrupt, buildStream(a, io, file, .{ .objects = 1, .bytes = 6 }, &source));
    try file.setLength(io, 0);
    source = .{ .records = &.{ valid, valid } };
    try testing.expectError(error.Corrupt, buildStream(a, io, file, .{ .objects = 2, .bytes = 12 }, &source));
    try file.setLength(io, 0);
    source = .{ .records = &.{valid} };
    try testing.expectError(error.Corrupt, buildStream(a, io, file, .{ .objects = 1, .bytes = 5 }, &source));
    try file.setLength(io, 0);
    source = .{ .records = &.{valid} };
    try testing.expectError(error.Corrupt, buildStream(a, io, file, .{ .objects = 1, .bytes = 7 }, &source));
    try file.setLength(io, 0);
    source = .{ .records = &.{valid} };
    try testing.expectError(error.EndOfStream, buildStream(a, io, file, .{ .objects = 2, .bytes = 6 }, &source));
    try file.setLength(io, 0);
    try testing.expectError(error.Overflow, buildStream(a, io, file, .{ .objects = 0, .bytes = std.math.maxInt(u64) }, &source));
}

// BEGIN VECTORS
const observations =
    \\0 1 8448
    \\1 1 8456
    \\127 1 9464
    \\128 1 9472
    \\129 2 26376
    \\16383 2 1220856
    \\16384 2 1220864
    \\16385 3 1246216
;
// END VECTORS

test "transaction checkpoint index Bend2 height and file length against emitted pages" {
    const testing = std.testing;
    const a = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var actual: std.Io.Writer.Allocating = .init(a);
    defer actual.deinit();
    for ([_]usize{ 0, 1, 127, 128, 129, 16383, 16384, 16385 }, 0..) |count, trial| {
        var builder = retention.Builder.init(a, .{ .objects = count, .bytes = 8 * count });
        defer builder.deinit();
        for (0..count) |i| {
            var bytes: [8]u8 = undefined;
            std.mem.writeInt(u64, &bytes, i, .little);
            try builder.put(@import("arena.zig").blake3Multihash(&bytes), &bytes);
        }
        const snapshot = try builder.finish();
        defer snapshot.release();
        const file = try tmp.dir.createFile(io, "bend-geometry", .{ .read = true, .truncate = true });
        defer file.close(io);
        const seal = try build(a, io, file, snapshot);
        const records = try a.alloc(retention.Record, count);
        defer a.free(records);
        for (records, 0..) |*record, i| record.* = snapshot.at(i).?;
        var source = TestSource{ .records = records };
        try file.setLength(io, 0);
        try testing.expectEqual(seal, try buildStream(a, io, file, snapshot.stats(), &source));
        try verifyStream(a, io, file, seal);
        if (trial > 0) try actual.writer.writeByte('\n');
        try actual.writer.print("{d} {d} {d}", .{ count, (try decode(&seal)).level_count, try file.length(io) });
    }
    try testing.expectEqualStrings(observations, actual.written());
}
