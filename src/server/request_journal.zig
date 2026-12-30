//! RU-05 §§6.1–6.3 private request journal. The RU-05 server holds the store
//! lock and serializes calls. The journal owns its file, borrows the directory,
//! and leaves reconciliation of rows and swaps against the engine to its caller.
const std = @import("std");
const payload = @import("../storage/store_payload.zig");
const frame = @import("../storage/store_frame.zig");
const format = @import("../storage/grove_format.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const name = "private-requests";
pub const temp_name = name ++ ".tmp";
pub const header_size = 64;
pub const compact_above = 4 << 20;
pub const max_swaps = payload.max_swaps;
pub const Id = [16]u8;
pub const Hash = [34]u8;
pub const Digest = [32]u8;

const magic = "RURALRQ1";
const length_size = @sizeOf(u32);
const tag_size = @sizeOf(u8);
const line_overhead = length_size + @sizeOf(Digest);
const minimum_body = tag_size + @sizeOf(Id);
const numbered_body = minimum_body + @sizeOf(u64);
const request_body = numbered_body + @sizeOf(Digest);
const max_body = request_body + frame.max_message_payload;
const absent_hash: Hash = @splat(0);
const small_buffer = 16 << 10;
const max_batch_buffer = 1 << 20;

pub const Number = struct { id: Id, number: u64 };
pub const Row = struct { id: Id, number: u64, digest: Digest, node: []const u8, sequence: u64, hash: Hash };
pub const Swap = struct { key: []const u8, expected: ?Hash = null, new: ?Hash = null };
pub const SwapBegins = struct { id: Id, number: u64, digest: Digest, swaps: []const Swap };

const Tag = enum(u8) { client = 1, row = 2, swap_begins = 3, swap_done = 4, struck_out = 5, in_doubt = 6, seen = 7, client_forgotten = 8 };
pub const Line = union(Tag) {
    client: Id,
    row: Row,
    swap_begins: SwapBegins,
    swap_done: Number,
    struck_out: Number,
    in_doubt: Number,
    seen: Number,
    client_forgotten: Id,
};

pub fn encodeHeader(store_id: Id) [header_size]u8 {
    var bytes: [header_size]u8 = @splat(0);
    bytes[0..8].* = magic.*;
    bytes[8..24].* = store_id;
    Sha256.hash(bytes[0..32], bytes[32..64], .{});
    return bytes;
}

pub fn decodeHeader(bytes: []const u8) error{DamagedHeader}!Id {
    if (bytes.len != header_size or !std.mem.eql(u8, bytes[0..8], magic) or
        !std.mem.allEqual(u8, bytes[24..32], 0)) return error.DamagedHeader;
    var actual: Digest = undefined;
    Sha256.hash(bytes[0..32], &actual, .{});
    if (!std.mem.eql(u8, &actual, bytes[32..64])) return error.DamagedHeader;
    return bytes[8..24].*;
}

pub fn requestDigest(operation: u16, bytes: []const u8) Digest {
    var op_bytes: [2]u8 = undefined;
    std.mem.writeInt(u16, &op_bytes, operation, .little);
    var hash = Sha256.init(.{});
    hash.update(&op_bytes);
    hash.update(bytes);
    return hash.finalResult();
}

fn checkHash(hash: Hash) error{Malformed}!void {
    if ((hash[0] != 0x12 and hash[0] != 0x1e) or hash[1] != 0x20) return error.Malformed;
}

pub fn encodedSize(line: Line) error{Malformed}!usize {
    const body_size: usize = switch (line) {
        .client, .client_forgotten => minimum_body,
        .swap_done, .struck_out, .in_doubt => |entry| if (entry.number != 0) numbered_body else return error.Malformed,
        .seen => numbered_body,
        .row => |entry| row: {
            if (entry.number == 0 or entry.sequence == 0) return error.Malformed;
            format.validateNode(entry.node) catch return error.Malformed;
            try checkHash(entry.hash);
            break :row request_body + 4 + entry.node.len + @sizeOf(u64) + @sizeOf(Hash);
        },
        .swap_begins => |entry| swaps: {
            if (entry.number == 0 or entry.swaps.len == 0 or entry.swaps.len > max_swaps) return error.Malformed;
            var bytes: usize = 1;
            for (entry.swaps) |swap| {
                // Key semantics, including encoding, belong to the engine.
                // Journal fields obey the RU-05 payload's aggregate bound.
                const fixed = 4 + 2 * (1 + @sizeOf(Hash));
                if (fixed > frame.max_message_payload - bytes) return error.Malformed;
                bytes += fixed;
                if (swap.key.len > frame.max_message_payload - bytes) return error.Malformed;
                bytes += swap.key.len;
                if (swap.expected) |hash| try checkHash(hash);
                if (swap.new) |hash| try checkHash(hash);
            }
            break :swaps request_body + bytes;
        },
    };
    return line_overhead + body_size;
}

const Writer = struct {
    rest: []u8,

    fn bytes(w: *Writer, data: []const u8) void {
        @memcpy(w.rest[0..data.len], data);
        w.rest = w.rest[data.len..];
    }

    fn int(w: *Writer, comptime T: type, value: T) void {
        std.mem.writeInt(T, w.rest[0..@sizeOf(T)], value, .little);
        w.rest = w.rest[@sizeOf(T)..];
    }

    fn numbered(w: *Writer, id: Id, number: u64) void {
        w.bytes(&id);
        w.int(u64, number);
    }

    fn string(w: *Writer, data: []const u8) void {
        w.int(u32, @intCast(data.len));
        w.bytes(data);
    }

    fn optionalHash(w: *Writer, hash: ?Hash) void {
        w.int(u8, @intFromBool(hash != null));
        w.bytes(&(hash orelse absent_hash));
    }
};

/// Encode one complete line into caller-owned storage.
pub fn encodeLine(out: []u8, line: Line) error{ Malformed, BufferTooSmall }![]u8 {
    const size = try encodedSize(line);
    if (out.len < size) return error.BufferTooSmall;
    encodeSized(out[0..size], line);
    return out[0..size];
}

fn encodeSized(out: []u8, line: Line) void {
    const hashed = out[0 .. out.len - @sizeOf(Digest)];
    var w = Writer{ .rest = hashed };
    w.int(u32, @intCast(out.len - line_overhead));
    w.int(u8, @intFromEnum(std.meta.activeTag(line)));
    switch (line) {
        .client, .client_forgotten => |id| w.bytes(&id),
        .swap_done, .struck_out, .in_doubt, .seen => |entry| w.numbered(entry.id, entry.number),
        .row => |entry| {
            w.numbered(entry.id, entry.number);
            w.bytes(&entry.digest);
            w.string(entry.node);
            w.int(u64, entry.sequence);
            w.bytes(&entry.hash);
        },
        .swap_begins => |entry| {
            w.numbered(entry.id, entry.number);
            w.bytes(&entry.digest);
            w.int(u8, @intCast(entry.swaps.len));
            for (entry.swaps) |swap| {
                w.string(swap.key);
                w.optionalHash(swap.expected);
                w.optionalHash(swap.new);
            }
        },
    }
    std.debug.assert(w.rest.len == 0);
    Sha256.hash(hashed, out[hashed.len..][0..@sizeOf(Digest)], .{});
}

fn bodyLength(bytes: *const [length_size]u8) error{Malformed}!usize {
    const len = std.mem.readInt(u32, bytes, .little);
    if (len < minimum_body or len > max_body) return error.Malformed;
    return len;
}

/// Decode exactly one framed line. Node names and swap keys borrow `bytes`.
/// A decoded swap's descriptor slice borrows `swap_storage`.
pub fn decodeLine(bytes: []const u8, swap_storage: *[max_swaps]Swap) error{Malformed}!Line {
    if (bytes.len < line_overhead) return error.Malformed;
    const len = try bodyLength(bytes[0..length_size]);
    if (bytes.len != line_overhead + len) return error.Malformed;
    const hashed = bytes[0 .. length_size + len];
    var actual: Digest = undefined;
    Sha256.hash(hashed, &actual, .{});
    if (!std.mem.eql(u8, &actual, bytes[hashed.len..])) return error.Malformed;
    var reader = payload.Reader.init(hashed[length_size..]);
    const tag = std.enums.fromInt(Tag, try reader.int(u8)) orelse return error.Malformed;
    const id = (try reader.id()).*;
    const line: Line = switch (tag) {
        .client => .{ .client = id },
        .client_forgotten => .{ .client_forgotten = id },
        .swap_done => .{ .swap_done = .{ .id = id, .number = try reader.int(u64) } },
        .struck_out => .{ .struck_out = .{ .id = id, .number = try reader.int(u64) } },
        .in_doubt => .{ .in_doubt = .{ .id = id, .number = try reader.int(u64) } },
        .seen => .{ .seen = .{ .id = id, .number = try reader.int(u64) } },
        .row => .{ .row = .{
            .id = id,
            .number = try reader.int(u64),
            .digest = (try reader.take(@sizeOf(Digest)))[0..@sizeOf(Digest)].*,
            .node = try reader.limitedBytes(32),
            .sequence = try reader.int(u64),
            .hash = (try reader.hash()).*,
        } },
        .swap_begins => swaps: {
            const number = try reader.int(u64);
            const digest = (try reader.take(@sizeOf(Digest)))[0..@sizeOf(Digest)].*;
            if (reader.remaining.len > frame.max_message_payload) return error.Malformed;
            const swaps = swap_storage[0..try reader.swapCount()];
            for (swaps) |*swap| {
                const field = try reader.swap();
                swap.* = .{
                    .key = field.key,
                    .expected = if (field.expected) |hash| hash.* else null,
                    .new = if (field.new) |hash| hash.* else null,
                };
            }
            break :swaps .{ .swap_begins = .{ .id = id, .number = number, .digest = digest, .swaps = swaps } };
        },
    };
    try reader.finish();
    _ = try encodedSize(line);
    return line;
}

pub const Recovery = struct {
    created: bool = false,
    quarantined: bool = false,
    truncated_bytes: u64 = 0,
};

pub const Journal = struct {
    a: Allocator,
    io: Io,
    dir: Io.Dir,
    file: Io.File,
    store_id: Id,
    end: u64 = header_size,
    recovery: Recovery = .{},
    poisoned: bool = false,
    /// Successful calls to sync on this handle; initialization and replacement
    /// barriers do not count as request-journal syncs.
    sync_count: u64 = 0,
    fail_sync_for_test: if (@import("builtin").is_test) bool else void = if (@import("builtin").is_test) false else {},

    /// Recover the longest valid prefix and sync it before returning. Bad or
    /// foreign headers are preserved under the life-qualified damaged name.
    /// A failed open does not start serving any requests.
    pub fn open(a: Allocator, io: Io, dir: Io.Dir, store_id: Id, life: Id) !Journal {
        var recovered: Recovery = .{};
        const file = existingFile(io, dir) catch |err| switch (err) {
            error.FileNotFound => return create(a, io, dir, store_id, .{ .created = true }),
            else => return err,
        };
        var owned = true;
        defer if (owned) file.close(io);
        var header: [header_size]u8 = undefined;
        const n = try file.readPositionalAll(io, &header, 0);
        const id = decodeHeader(header[0..n]) catch null;
        if (id == null or !std.mem.eql(u8, &id.?, &store_id)) {
            const suffix = std.fmt.bytesToHex(life, .lower);
            const damaged = name ++ ".damaged-" ++ suffix;
            try dir.renamePreserve(name, dir, damaged, io);
            try syncDir(io, dir);
            return create(a, io, dir, store_id, .{ .created = true, .quarantined = true });
        }
        const limit = (try file.stat(io)).size;
        var reader: DiskReader = .{ .a = a, .io = io, .file = file, .limit = limit };
        defer reader.deinit();
        while (true) {
            const line = reader.next() catch |err| switch (err) {
                error.Malformed => break,
                else => return err,
            };
            if (line == null) break;
        }
        if (reader.offset != limit) {
            try file.setLength(io, reader.offset);
            recovered.truncated_bytes = limit - reader.offset;
        }
        try file.sync(io);
        // A prior creation or replacement may have lost its directory sync.
        try syncDir(io, dir);
        owned = false;
        return .{ .a = a, .io = io, .dir = dir, .file = file, .store_id = store_id, .end = reader.offset, .recovery = recovered };
    }

    pub fn close(j: *Journal) void {
        j.file.close(j.io);
        j.* = undefined;
    }

    /// Visit verified lines through the current file end. Slices borrow scratch
    /// memory until the callback returns. The callback may not mutate `j`.
    pub fn scan(j: *const Journal, ctx: anytype, comptime visit: anytype) !void {
        if (j.poisoned) return error.JournalPoisoned;
        var reader: DiskReader = .{ .a = j.a, .io = j.io, .file = j.file, .limit = j.end };
        defer reader.deinit();
        while (try reader.next()) |line| try visit(ctx, line);
    }

    /// Stage one line. The caller syncs before appending engine rows or
    /// making a swap. Unsynced swap completion may precede the answer.
    pub fn append(j: *Journal, line: Line) !void {
        if (j.poisoned) return error.JournalPoisoned;
        j.end = writeLine(j.a, j.io, j.file, j.end, line) catch |err| switch (err) {
            error.Malformed, error.OutOfMemory, error.JournalTooLarge => return err,
            else => {
                j.poisoned = true;
                return err;
            },
        };
    }

    /// Use for first client registration, before returning WELCOME, and for
    /// a swap-begins line before invoking the engine.
    pub fn appendSynced(j: *Journal, line: Line) !void {
        try j.append(line);
        try j.sync();
    }

    /// Sync one append group or a batch of recovery strike-outs. Contiguous
    /// row/seen batches keep their wire order and need only one bounded write.
    pub fn appendBatchSynced(j: *Journal, lines: []const Line) !void {
        if (j.poisoned) return error.JournalPoisoned;
        var total: u64 = 0;
        var buffered = lines.len > 1;
        for (lines) |line| {
            const size = try encodedSize(line);
            total = std.math.add(u64, total, size) catch return error.JournalTooLarge;
            buffered = buffered and (line == .row or line == .seen);
        }
        const end = std.math.add(u64, j.end, total) catch return error.JournalTooLarge;
        if (!buffered or total > max_batch_buffer) return j.appendSequential(lines);

        var small: [small_buffer]u8 = undefined;
        const size: usize = @intCast(total);
        const bytes = if (size <= small.len) small[0..size] else j.a.alloc(u8, size) catch return j.appendSequential(lines);
        defer if (size > small.len) j.a.free(bytes);
        var at: usize = 0;
        for (lines) |line| {
            const line_size = encodedSize(line) catch unreachable;
            encodeSized(bytes[at..][0..line_size], line);
            at += line_size;
        }
        j.file.writePositionalAll(j.io, bytes, j.end) catch |err| {
            // A failed write can have reached disk even if end did not move.
            j.poisoned = true;
            return err;
        };
        j.end = end;
        try j.sync();
    }

    fn appendSequential(j: *Journal, lines: []const Line) !void {
        const start = j.end;
        errdefer if (j.end != start) {
            j.poisoned = true;
        };
        for (lines) |line| try j.append(line);
        try j.sync();
    }

    pub fn sync(j: *Journal) !void {
        if (j.poisoned) return error.JournalPoisoned;
        if (@import("builtin").is_test and j.fail_sync_for_test) {
            j.poisoned = true;
            return error.InputOutput;
        }
        j.file.sync(j.io) catch |err| {
            j.poisoned = true;
            return err;
        };
        j.sync_count +|= 1;
    }

    pub fn needsCompaction(j: Journal) bool {
        return j.end > compact_above;
    }

    /// Atomically replace the journal between groups with the lines selected
    /// by the server's request state. The live handle advances after dir sync.
    pub fn compact(j: *Journal, retained: []const Line) !void {
        if (j.poisoned) return error.JournalPoisoned;
        j.dir.deleteFile(j.io, temp_name) catch |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        };
        const file = try j.dir.createFile(j.io, temp_name, .{ .read = true, .exclusive = true, .permissions = .fromMode(0o600) });
        var owned = true;
        defer if (owned) file.close(j.io);
        var named = true;
        defer if (named) j.dir.deleteFile(j.io, temp_name) catch {};
        try file.writePositionalAll(j.io, &encodeHeader(j.store_id), 0);
        var offset: u64 = header_size;
        for (retained) |line| offset = try writeLine(j.a, j.io, file, offset, line);
        try file.sync(j.io);
        try j.dir.rename(temp_name, j.dir, name, j.io);
        named = false;
        syncDir(j.io, j.dir) catch |err| {
            j.poisoned = true;
            return err;
        };
        j.file.close(j.io);
        j.file = file;
        j.end = offset;
        owned = false;
    }
};

fn existingFile(io: Io, dir: Io.Dir) !Io.File {
    const expected = try dir.statFile(io, name, .{ .follow_symlinks = false });
    if (expected.kind != .file or expected.nlink != 1) return error.UnsafeJournal;
    const file = try dir.openFile(io, name, .{ .mode = .read_write, .allow_directory = false, .follow_symlinks = false });
    errdefer file.close(io);
    const actual = try file.stat(io);
    if (actual.kind != .file or actual.nlink != 1 or actual.inode != expected.inode) return error.UnsafeJournal;
    return file;
}

fn create(a: Allocator, io: Io, dir: Io.Dir, store_id: Id, recovery: Recovery) !Journal {
    // Publish only the already-synced complete header, with no overwrite.
    var temp = try dir.createFileAtomic(io, name, .{ .permissions = .fromMode(0o600) });
    defer temp.deinit(io);
    try temp.file.writePositionalAll(io, &encodeHeader(store_id), 0);
    try temp.file.sync(io);
    try temp.link(io);
    try syncDir(io, dir);
    return .{ .a = a, .io = io, .dir = dir, .file = try existingFile(io, dir), .store_id = store_id, .recovery = recovery };
}

fn syncDir(io: Io, dir: Io.Dir) !void {
    const file = try dir.openFile(io, ".", .{ .allow_directory = true });
    defer file.close(io);
    try file.sync(io);
}

fn writeLine(a: Allocator, io: Io, file: Io.File, offset: u64, line: Line) !u64 {
    const size = try encodedSize(line);
    const end = std.math.add(u64, offset, size) catch return error.JournalTooLarge;
    var small: [small_buffer]u8 = undefined;
    const bytes = if (size <= small.len) small[0..size] else try a.alloc(u8, size);
    defer if (size > small.len) a.free(bytes);
    encodeSized(bytes, line);
    try file.writePositionalAll(io, bytes, offset);
    return end;
}

const DiskReader = struct {
    a: Allocator,
    io: Io,
    file: Io.File,
    limit: u64,
    offset: u64 = header_size,
    heap: std.ArrayList(u8) = .empty,
    small: [small_buffer]u8 = undefined,
    swaps: [max_swaps]Swap = undefined,

    fn deinit(r: *DiskReader) void {
        r.heap.deinit(r.a);
    }

    fn next(r: *DiskReader) !?Line {
        if (r.offset == r.limit) return null;
        if (r.offset > r.limit or r.limit - r.offset < length_size) return error.Malformed;
        var length: [length_size]u8 = undefined;
        if (try r.file.readPositionalAll(r.io, &length, r.offset) != length_size) return error.Malformed;
        const size = line_overhead + try bodyLength(&length);
        if (size > r.limit - r.offset) return error.Malformed;
        const bytes = if (size <= r.small.len) r.small[0..size] else large: {
            try r.heap.resize(r.a, size);
            break :large r.heap.items;
        };
        bytes[0..length_size].* = length;
        if (try r.file.readPositionalAll(r.io, bytes[length_size..], r.offset + length_size) != size - length_size) return error.Malformed;
        const line = try decodeLine(bytes, &r.swaps);
        r.offset += size;
        return line;
    }
};

const testing = std.testing;
const test_id: Id = @splat(1);
const test_store: Id = @splat(2);
const test_life: Id = @splat(3);
const test_hash: Hash = .{ 0x12, 0x20 } ++ @as(Digest, @splat(4));
const test_new: Hash = .{ 0x1e, 0x20 } ++ @as(Digest, @splat(5));
const test_digest: Digest = @splat(6);
const example_lines = [_]Line{
    .{ .client = test_id },
    .{ .row = .{ .id = test_id, .number = 1, .digest = test_digest, .node = "atlas", .sequence = 2, .hash = test_hash } },
    .{ .swap_begins = .{ .id = test_id, .number = 2, .digest = test_digest, .swaps = &.{
        .{ .key = "key/one", .expected = test_hash, .new = test_new },
        .{ .key = "\x00\xff" },
    } } },
    .{ .swap_done = .{ .id = test_id, .number = 2 } },
    .{ .struck_out = .{ .id = test_id, .number = 3 } },
    .{ .in_doubt = .{ .id = test_id, .number = 4 } },
    .{ .seen = .{ .id = test_id, .number = 4 } },
    .{ .client_forgotten = test_id },
};

fn rehash(bytes: []u8) void {
    const end = bytes.len - @sizeOf(Digest);
    Sha256.hash(bytes[0..end], bytes[end..][0..@sizeOf(Digest)], .{});
}

const Check = struct {
    lines: []const Line,
    index: usize = 0,

    fn visit(check: *Check, actual: Line) anyerror!void {
        try testing.expect(check.index < check.lines.len);
        var expected_bytes: [512]u8 = undefined;
        var actual_bytes: [512]u8 = undefined;
        try testing.expectEqualSlices(u8, try encodeLine(&expected_bytes, check.lines[check.index]), try encodeLine(&actual_bytes, actual));
        check.index += 1;
    }

    fn scan(check: *Check, journal: Journal) !void {
        try journal.scan(check, visit);
        try testing.expectEqual(check.lines.len, check.index);
    }
};

test "transaction journal all eight line layouts, bounded decoding, hashes and truncation" {
    const header = encodeHeader(test_store);
    try testing.expectEqual(64, header.len);
    try testing.expectEqualSlices(u8, "RURALRQ1" ++ test_store ++ [_]u8{0} ** 8, header[0..32]);
    try testing.expectEqual(test_store, try decodeHeader(&header));
    for (0..header.len) |at| {
        try testing.expectError(error.DamagedHeader, decodeHeader(header[0..at]));
        var damaged = header;
        damaged[at] ^= 0x01;
        try testing.expectError(error.DamagedHeader, decodeHeader(&damaged));
    }
    const known_digest = "3114840bce8474a327c82291c1647ac9bbbe89bdc1a866872bc51c9c5872e0c5";
    var digest: Digest = undefined;
    _ = try std.fmt.hexToBytes(&digest, known_digest);
    try testing.expectEqual(digest, requestDigest(0x0040, "hello"));

    var swaps: [max_swaps]Swap = undefined;
    for (example_lines, 1..) |line, tag| {
        var buf: [512]u8 = undefined;
        const bytes = try encodeLine(&buf, line);
        try testing.expectEqual(tag, bytes[length_size]);
        try testing.expectEqual(bytes.len - line_overhead, std.mem.readInt(u32, bytes[0..4], .little));
        try testing.expectEqualSlices(u8, &test_id, bytes[5..21]);
        const decoded = try decodeLine(bytes, &swaps);
        var copy: [512]u8 = undefined;
        try testing.expectEqualSlices(u8, bytes, try encodeLine(&copy, decoded));
        try testing.expectError(error.BufferTooSmall, encodeLine(copy[0 .. bytes.len - 1], line));
        for (0..bytes.len) |at| {
            try testing.expectError(error.Malformed, decodeLine(bytes[0..at], &swaps));
            bytes[at] ^= 1;
            try testing.expectError(error.Malformed, decodeLine(bytes, &swaps));
            bytes[at] ^= 1;
        }
        buf[bytes.len] = 0;
        try testing.expectError(error.Malformed, decodeLine(buf[0 .. bytes.len + 1], &swaps));
    }

    var buf: [512]u8 = undefined;
    const swap = try encodeLine(&buf, example_lines[2]);
    const count_at = length_size + request_body;
    const first_tag_at = count_at + 1 + 4 + "key/one".len;
    swap[count_at] = 17;
    rehash(swap);
    try testing.expectError(error.Malformed, decodeLine(swap, &swaps));
    _ = try encodeLine(&buf, example_lines[2]);
    swap[first_tag_at] = 0; // A flagged-absent hash must store zero bytes.
    rehash(swap);
    try testing.expectError(error.Malformed, decodeLine(swap, &swaps));
    const row = try encodeLine(&buf, example_lines[1]);
    row[length_size + request_body + 4] = '/';
    rehash(row);
    try testing.expectError(error.Malformed, decodeLine(row, &swaps));
}

test "transaction journal durable creation, append batch, compaction and reopen" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var journal = try Journal.open(testing.allocator, io, tmp.dir, test_store, test_life);
        defer journal.close();
        try testing.expectEqual(Recovery{ .created = true }, journal.recovery);
        try journal.appendSynced(example_lines[0]);
        try journal.appendBatchSynced(example_lines[1..3]);
        try journal.append(example_lines[3]);
        try journal.sync();
        var check = Check{ .lines = example_lines[0..4] };
        try check.scan(journal);
        try testing.expect(!journal.needsCompaction());

        // The temporary name can survive a crash before rename.
        const stale = try tmp.dir.createFile(io, temp_name, .{ .exclusive = true });
        stale.close(io);
        const bad = Line{ .row = .{ .id = test_id, .number = 0, .digest = test_digest, .node = "atlas", .sequence = 1, .hash = test_hash } };
        try testing.expectError(error.Malformed, journal.compact(&.{bad}));
        check.index = 0;
        try check.scan(journal);
        const retained = [_]Line{ example_lines[0], example_lines[6] };
        try journal.compact(&retained);
        try journal.appendSynced(example_lines[7]);
        try testing.expectError(error.FileNotFound, tmp.dir.statFile(io, temp_name, .{}));
        const expected = [_]Line{ example_lines[0], example_lines[6], example_lines[7] };
        var compacted = Check{ .lines = &expected };
        try compacted.scan(journal);
    }

    var journal = try Journal.open(testing.allocator, io, tmp.dir, test_store, test_life);
    defer journal.close();
    try testing.expectEqual(Recovery{}, journal.recovery);
    const expected = [_]Line{ example_lines[0], example_lines[6], example_lines[7] };
    var compacted = Check{ .lines = &expected };
    try compacted.scan(journal);
}

test "transaction journal cuts the first bad suffix and keeps the previous lines" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var first_bytes: [512]u8 = undefined;
    const first = try encodeLine(&first_bytes, example_lines[0]);
    var tail_bytes: [512]u8 = undefined;
    const tail = try encodeLine(&tail_bytes, example_lines[2]);
    const header = encodeHeader(test_store);
    for (1..tail.len + 2) |cut| {
        const file = try tmp.dir.createFile(io, name, .{});
        defer file.close(io);
        try file.writePositionalAll(io, &header, 0);
        try file.writePositionalAll(io, first, header_size);
        const valid_end = header_size + first.len;
        if (cut < tail.len) {
            try file.writePositionalAll(io, tail[0..cut], valid_end);
        } else {
            try file.writePositionalAll(io, tail, valid_end);
            if (cut == tail.len) {
                try file.writePositionalAll(io, &.{tail[tail.len - 1] ^ 1}, valid_end + tail.len - 1);
            } else {
                try file.writePositionalAll(io, &.{ 0xff, 0xff, 0xff, 0xff }, valid_end);
            }
            // Authenticated lines after the first invalid line do not survive.
            try file.writePositionalAll(io, first, valid_end + tail.len);
        }
        var journal = try Journal.open(testing.allocator, io, tmp.dir, test_store, test_life);
        defer journal.close();
        try testing.expectEqual(valid_end, journal.end);
        try testing.expectEqual(if (cut < tail.len) cut else tail.len + first.len, journal.recovery.truncated_bytes);
        try testing.expectEqual(valid_end, (try file.stat(io)).size);
        var check = Check{ .lines = example_lines[0..1] };
        try check.scan(journal);
    }
}

test "transaction journal quarantines damaged and foreign headers without overwrite" {
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const bad_headers = [_][]const u8{ "RURALRQ1", &encodeHeader(test_id) };
    for (bad_headers, 0..) |bad, index| {
        const repeated_byte: u8 = @intCast(index + 1);
        const life: Id = @splat(repeated_byte);
        const suffix = std.fmt.bytesToHex(life, .lower);
        const quarantine = name ++ ".damaged-" ++ suffix;
        const file = try tmp.dir.createFile(io, name, .{});
        try file.writePositionalAll(io, bad, 0);
        file.close(io);

        var journal = try Journal.open(testing.allocator, io, tmp.dir, test_store, life);
        try testing.expectEqual(Recovery{ .created = true, .quarantined = true }, journal.recovery);
        journal.close();
        const quarantined = try tmp.dir.openFile(io, quarantine, .{});
        defer quarantined.close(io);
        var bytes: [header_size + 1]u8 = undefined;
        const count = try quarantined.readPositionalAll(io, &bytes, 0);
        try testing.expectEqualSlices(u8, bad, bytes[0..count]);
        var fresh = try Journal.open(testing.allocator, io, tmp.dir, test_store, life);
        defer fresh.close();
        try testing.expectEqual(Recovery{}, fresh.recovery);
        var empty = Check{ .lines = &.{} };
        try empty.scan(fresh);

        const corrupt = try tmp.dir.openFile(io, name, .{ .mode = .read_write });
        defer corrupt.close(io);
        try corrupt.setLength(io, 3);
        try testing.expectError(error.PathAlreadyExists, Journal.open(testing.allocator, io, tmp.dir, test_store, life));
        const still = try quarantined.readPositionalAll(io, &bytes, 0);
        try testing.expectEqualSlices(u8, bad, bytes[0..still]);
    }
}

test "transaction journal streams a large bounded line and checks torn lengths before allocating" {
    const io = testing.io;
    const a = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        var journal = try Journal.open(a, io, tmp.dir, test_store, test_life);
        defer journal.close();
        const key = try a.alloc(u8, compact_above);
        defer a.free(key);
        @memset(key, 0x7f);
        const swap = Line{ .swap_begins = .{ .id = test_id, .number = 1, .digest = test_digest, .swaps = &.{.{ .key = key }} } };
        try journal.appendSynced(swap);
        try testing.expect(journal.needsCompaction());
        const Large = struct {
            count: usize = 0,

            fn visit(state: *@This(), line: Line) anyerror!void {
                try testing.expectEqual(Tag.swap_begins, std.meta.activeTag(line));
                const found = line.swap_begins.swaps[0].key;
                try testing.expectEqual(compact_above, found.len);
                try testing.expect(std.mem.allEqual(u8, found, 0x7f));
                state.count += 1;
            }
        };
        var large: Large = .{};
        try journal.scan(&large, Large.visit);
        try testing.expectEqual(1, large.count);
        try journal.compact(example_lines[0..1]);
        try testing.expect(!journal.needsCompaction());
        var torn: [length_size]u8 = undefined;
        std.mem.writeInt(u32, &torn, max_body, .little);
        try journal.file.writePositionalAll(io, &torn, journal.end);
    }

    var refusing = testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    var repaired = try Journal.open(refusing.allocator(), io, tmp.dir, test_store, test_life);
    defer repaired.close();
    try testing.expectEqual(length_size, repaired.recovery.truncated_bytes);
    var check = Check{ .lines = example_lines[0..1] };
    try check.scan(repaired);
}

const BatchProbe = struct {
    target: Io.File.Handle,
    writes: usize = 0,
    syncs: usize = 0,
    fault: enum { none, write, sync } = .none,

    threadlocal var active: ?*BatchProbe = null;

    fn write(userdata: ?*anyopaque, file: Io.File, header: []const u8, data: []const []const u8, splat: usize, offset: u64) Io.File.WritePositionalError!usize {
        if (active) |probe| if (file.handle == probe.target) {
            probe.writes += 1;
            if (probe.fault == .write) {
                _ = try testing.io.vtable.fileWritePositional(userdata, file, &.{}, &.{data[0][0..7]}, 1, offset);
                return error.InputOutput;
            }
        };
        return testing.io.vtable.fileWritePositional(userdata, file, header, data, splat, offset);
    }

    fn sync(userdata: ?*anyopaque, file: Io.File) Io.File.SyncError!void {
        if (active) |probe| if (file.handle == probe.target) {
            probe.syncs += 1;
            if (probe.fault == .sync) return error.InputOutput;
        };
        try testing.io.vtable.fileSync(userdata, file);
    }
};

test "transaction legacy journal writes canonical row and seen batches with one sync each" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = testing.allocator;
    var vtable = testing.io.vtable.*;
    vtable.fileWritePositional = BatchProbe.write;
    vtable.fileSync = BatchProbe.sync;
    const io: Io = .{ .vtable = &vtable, .userdata = testing.io.userdata };
    var log = try Journal.open(a, io, tmp.dir, test_store, test_life);
    defer log.close();
    var probe: BatchProbe = .{ .target = log.file.handle };
    BatchProbe.active = &probe;
    defer BatchProbe.active = null;

    const second_seen: Line = .{ .seen = .{ .id = @splat(22), .number = 6 } };
    var second_row = example_lines[1];
    second_row.row.node = "harbor";
    second_row.row.sequence += 1;
    const mixed = [_]Line{ example_lines[6], second_seen, example_lines[1], second_row };
    const batches = [_][]const Line{ mixed[0..2], mixed[2..], &mixed };
    var expected: std.ArrayList(u8) = .empty;
    defer expected.deinit(a);
    try expected.appendSlice(a, &encodeHeader(test_store));
    for (batches, 1..) |batch, count| {
        try log.appendBatchSynced(batch);
        try testing.expectEqual(count, probe.writes);
        try testing.expectEqual(count, probe.syncs);
        try testing.expectEqual(count, log.sync_count);
        for (batch) |line| {
            var bytes: [256]u8 = undefined;
            try expected.appendSlice(a, try encodeLine(&bytes, line));
        }
    }
    const actual = try a.alloc(u8, expected.items.len);
    defer a.free(actual);
    try testing.expectEqual(actual.len, try log.file.readPositionalAll(io, actual, 0));
    try testing.expectEqualSlices(u8, expected.items, actual);
    try testing.expectEqual(actual.len, log.end);

    const before = log.end;
    var invalid = second_row;
    invalid.row.sequence = 0;
    try testing.expectError(error.Malformed, log.appendBatchSynced(&.{ example_lines[6], invalid }));
    try testing.expectEqual(before, log.end);
    try testing.expectEqual(3, probe.writes);
    try testing.expectEqual(3, log.sync_count);
    try testing.expect(!log.poisoned);
    log.sync_count = std.math.maxInt(u64);
    try log.sync();
    try testing.expectEqual(std.math.maxInt(u64), log.sync_count);
}

test "transaction legacy journal uses the sequential writer above the buffer bound" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const a = testing.allocator;
    var vtable = testing.io.vtable.*;
    vtable.fileWritePositional = BatchProbe.write;
    vtable.fileSync = BatchProbe.sync;
    const io: Io = .{ .vtable = &vtable, .userdata = testing.io.userdata };
    var log = try Journal.open(a, io, tmp.dir, test_store, test_life);
    defer log.close();
    var probe: BatchProbe = .{ .target = log.file.handle };
    BatchProbe.active = &probe;
    defer BatchProbe.active = null;

    const seen = example_lines[6];
    const size = try encodedSize(seen);
    const count = max_batch_buffer / size + 1;
    const lines = try a.alloc(Line, count);
    defer a.free(lines);
    @memset(lines, seen);
    try log.appendBatchSynced(lines);
    try testing.expectEqual(count, probe.writes);
    try testing.expectEqual(1, probe.syncs);
    try testing.expectEqual(1, log.sync_count);
    try testing.expectEqual(header_size + count * size, log.end);
    var got: [line_overhead + numbered_body]u8 = undefined;
    var expected: [line_overhead + numbered_body]u8 = undefined;
    try testing.expectEqual(size, try log.file.readPositionalAll(io, &got, log.end - size));
    try testing.expectEqualSlices(u8, try encodeLine(&expected, seen), &got);
}

test "transaction legacy journal poisons a partial batch write or failed sync" {
    for ([_]@FieldType(BatchProbe, "fault"){ .write, .sync }) |fault| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        const a = testing.allocator;
        const lines = [_]Line{ example_lines[6], example_lines[1] };
        {
            var vtable = testing.io.vtable.*;
            vtable.fileWritePositional = BatchProbe.write;
            vtable.fileSync = BatchProbe.sync;
            const io: Io = .{ .vtable = &vtable, .userdata = testing.io.userdata };
            var log = try Journal.open(a, io, tmp.dir, test_store, test_life);
            defer log.close();
            try log.appendSynced(example_lines[0]);
            const before = log.end;
            var probe: BatchProbe = .{ .target = log.file.handle, .fault = fault };
            BatchProbe.active = &probe;
            defer BatchProbe.active = null;
            try testing.expectError(error.InputOutput, log.appendBatchSynced(&lines));
            try testing.expect(log.poisoned);
            try testing.expectEqual(1, log.sync_count);
            try testing.expectEqual(1, probe.writes);
            if (fault == .write) {
                try testing.expectEqual(0, probe.syncs);
                try testing.expectEqual(before, log.end);
                try testing.expectEqual(before + 7, (try log.file.stat(io)).size);
            } else try testing.expectEqual(1, probe.syncs);
            try testing.expectError(error.JournalPoisoned, log.appendBatchSynced(&lines));
        }
        var reopened = try Journal.open(a, testing.io, tmp.dir, test_store, test_life);
        defer reopened.close();
        try testing.expectEqual(0, reopened.sync_count);
        const persisted = [_]Line{ example_lines[0], lines[0], lines[1] };
        var check = Check{ .lines = persisted[0..if (fault == .write) @as(usize, 1) else persisted.len] };
        try check.scan(reopened);
        try testing.expectEqual(if (fault == .write) @as(u64, 7) else 0, reopened.recovery.truncated_bytes);
    }
}
