//! RK-06b: pack segments of the arena (design note ONE-APPEND sections 1-3).
//! One commit = one frame = one positional write + one sync of `arena/packs/NNNNNN.pack`.
//! Loose blob files stay the first read branch; a store without `packs/` never reaches this file
//! past one failed directory open. No path truncates or rewrites a segment: the only deletion is
//! the private staging file of crash row R2 (a last segment no longer than its header, whose
//! header is invalid), removed by the writer open under the store lock.
//!
//! Unlike the design note, RK-06b writes no `.idx` files. The
//! index is in memory only, rebuilt at every open by walking the frame headers of every segment
//! (the `.idx` is derived data, 1.5); open cost is therefore one header read per frame of the store.
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const faultio = @import("grove_fault_io.zig");

pub const Hash = [34]u8;

pub const dir_name = "packs";
pub const segment_magic = "RPKS0001";
pub const frame_magic = "RPKF0001";
pub const segment_header_bytes: usize = 64;
/// Format constants (1.1, 1.3).
pub const segment_limit: u64 = 64 * 1024 * 1024;
pub const max_frame_bytes: u64 = 32 * 1024 * 1024;
pub const max_blob_bytes: usize = 1024 * 1024;
pub const max_frame_blobs: u32 = 4096;
pub const max_owner_bytes: usize = 32;
/// magic, frame_len, seq, owner_len (before the owner bytes).
const fixed_prefix: usize = 8 + 8 + 8 + 1;
/// version, base, root, count (after the owner bytes).
const fixed_suffix: usize = 8 + 34 + 34 + 4;
const row_bytes: usize = 38;

pub fn multihash(bytes: []const u8) Hash {
    var out: Hash = undefined;
    out[0] = 0x1e;
    out[1] = 0x20;
    std.crypto.hash.Blake3.hash(bytes, out[2..], .{});
    return out;
}

/// Frame context: KV writes the namespace, the commit version and the two roots (1.3).
pub const Context = struct {
    owner: []const u8 = "",
    version: u64 = 0,
    base: Hash = @splat(0),
    root: Hash = @splat(0),
};

pub const Blob = struct { hash: Hash, bytes: []const u8 };
pub const Loc = struct { segment: u32, offset: u64, len: u32 };

pub fn frameLen(owner_len: usize, blobs: []const Blob) u64 {
    var total: u64 = fixed_prefix + owner_len + fixed_suffix + row_bytes * blobs.len + 34 + 34;
    for (blobs) |b| total += b.bytes.len;
    return total;
}

/// True when one more blob of `len` bytes still fits a frame that already holds `blobs`.
pub fn fits(owner_len: usize, blobs: []const Blob, len: usize) bool {
    if (blobs.len + 1 > max_frame_blobs) return false;
    return frameLen(owner_len, blobs) + row_bytes + len <= max_frame_bytes;
}

pub fn encodeSegmentHeader(segment: u32, first_seq: u64) [segment_header_bytes]u8 {
    var h: [segment_header_bytes]u8 = @splat(0);
    h[0..8].* = segment_magic.*;
    std.mem.writeInt(u32, h[8..12], segment, .little);
    std.mem.writeInt(u64, h[12..20], first_seq, .little);
    h[30..64].* = multihash(h[0..30]);
    return h;
}

pub const SegmentHeader = struct { segment: u32, first_seq: u64 };

pub fn decodeSegmentHeader(h: []const u8) ?SegmentHeader {
    if (h.len < segment_header_bytes) return null;
    if (!std.mem.eql(u8, h[0..8], segment_magic)) return null;
    for (h[20..30]) |b| if (b != 0) return null;
    if (!std.mem.eql(u8, h[30..64], &multihash(h[0..30]))) return null;
    return .{ .segment = std.mem.readInt(u32, h[8..12], .little), .first_seq = std.mem.readInt(u64, h[12..20], .little) };
}

/// Encodes a whole frame into `out` (exactly `frameLen` bytes).
pub fn encodeFrame(out: []u8, seq: u64, ctx: Context, blobs: []const Blob) void {
    std.debug.assert(out.len == frameLen(ctx.owner.len, blobs));
    var at: usize = 0;
    out[0..8].* = frame_magic.*;
    std.mem.writeInt(u64, out[8..16], out.len, .little);
    std.mem.writeInt(u64, out[16..24], seq, .little);
    out[24] = @intCast(ctx.owner.len);
    at = 25;
    @memcpy(out[at..][0..ctx.owner.len], ctx.owner);
    at += ctx.owner.len;
    std.mem.writeInt(u64, out[at..][0..8], ctx.version, .little);
    at += 8;
    out[at..][0..34].* = ctx.base;
    at += 34;
    out[at..][0..34].* = ctx.root;
    at += 34;
    std.mem.writeInt(u32, out[at..][0..4], @intCast(blobs.len), .little);
    at += 4;
    for (blobs) |b| {
        out[at..][0..34].* = b.hash;
        std.mem.writeInt(u32, out[at + 34 ..][0..4], @intCast(b.bytes.len), .little);
        at += row_bytes;
    }
    const hh = multihash(out[0..at]);
    out[at..][0..34].* = hh;
    at += 34;
    for (blobs) |b| {
        @memcpy(out[at..][0..b.bytes.len], b.bytes);
        at += b.bytes.len;
    }
    out[at..][0..34].* = hh;
    at += 34;
    std.debug.assert(at == out.len);
}

/// A frame header that passed validity rules 1 and 2.
pub const FrameHeader = struct {
    frame_len: u64,
    seq: u64,
    owner_buf: [max_owner_bytes]u8 = undefined,
    owner_len: u8,
    version: u64,
    base: Hash,
    root: Hash,
    /// `addr, len` rows (owned by the caller's allocator).
    rows: []Row,
    header_hash: Hash,
    /// Offset of the first blob byte, relative to the frame start.
    blobs_at: u64,

    pub const Row = struct { hash: Hash, len: u32 };
    pub fn owner(self: *const FrameHeader) []const u8 {
        return self.owner_buf[0..self.owner_len];
    }
    pub fn deinit(self: FrameHeader, a: Allocator) void {
        a.free(self.rows);
    }
};

/// Rules 1 and 2 for the frame at `off` of a file of `size` bytes. null = invalid (never an error
/// for bad bytes; I/O errors and allocation failures propagate).
pub fn readFrameHeader(a: Allocator, io: Io, file: Io.File, off: u64, size: u64) !?FrameHeader {
    if (off >= size or size - off < fixed_prefix + fixed_suffix + 68) return null;
    var pre: [fixed_prefix]u8 = undefined;
    if (try file.readPositionalAll(io, &pre, off) != pre.len) return null;
    if (!std.mem.eql(u8, pre[0..8], frame_magic)) return null;
    const frame_len = std.mem.readInt(u64, pre[8..16], .little);
    const owner_len: usize = pre[24];
    if (owner_len > max_owner_bytes) return null;
    if (frame_len > max_frame_bytes or frame_len > size - off) return null;
    if (frame_len < fixed_prefix + owner_len + fixed_suffix + row_bytes + 68) return null;
    var mid: [max_owner_bytes + fixed_suffix]u8 = undefined;
    const mid_len = owner_len + fixed_suffix;
    if (try file.readPositionalAll(io, mid[0..mid_len], off + fixed_prefix) != mid_len) return null;
    const count = std.mem.readInt(u32, mid[mid_len - 4 ..][0..4], .little);
    if (count == 0 or count > max_frame_blobs) return null;
    const head_len: u64 = fixed_prefix + mid_len + row_bytes * @as(u64, count);
    if (head_len + 68 > frame_len) return null;
    const head = try a.alloc(u8, @intCast(head_len + 34));
    defer a.free(head);
    if (try file.readPositionalAll(io, head, off) != head.len) return null;
    const hh: Hash = head[@intCast(head_len)..][0..34].*;
    if (!std.mem.eql(u8, &hh, &multihash(head[0..@intCast(head_len)]))) return null;
    const rows = try a.alloc(FrameHeader.Row, count);
    errdefer a.free(rows);
    var sum: u64 = 0;
    var at: usize = fixed_prefix + mid_len;
    for (rows) |*r| {
        r.hash = head[at..][0..34].*;
        r.len = std.mem.readInt(u32, head[at + 34 ..][0..4], .little);
        if (r.hash[0] != 0x1e or r.hash[1] != 0x20 or r.len > max_blob_bytes) {
            a.free(rows);
            return null;
        }
        sum += r.len;
        at += row_bytes;
    }
    if (head_len + 34 + sum + 34 != frame_len) {
        a.free(rows);
        return null;
    }
    var h: FrameHeader = .{
        .frame_len = frame_len,
        .seq = std.mem.readInt(u64, pre[16..24], .little),
        .owner_len = @intCast(owner_len),
        .version = std.mem.readInt(u64, mid[owner_len..][0..8], .little),
        .base = mid[owner_len + 8 ..][0..34].*,
        .root = mid[owner_len + 42 ..][0..34].*,
        .rows = rows,
        .header_hash = hh,
        .blobs_at = head_len + 34,
    };
    @memcpy(h.owner_buf[0..owner_len], mid[0..owner_len]);
    return h;
}

/// Rules 3 and 4 for a frame whose header passed rules 1 and 2.
pub fn frameBodyValid(a: Allocator, io: Io, file: Io.File, off: u64, h: *const FrameHeader) !bool {
    var at = off + h.blobs_at;
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(a);
    for (h.rows) |r| {
        try buf.resize(a, r.len);
        if (try file.readPositionalAll(io, buf.items, at) != r.len) return false;
        if (!std.mem.eql(u8, &multihash(buf.items), &r.hash)) return false;
        at += r.len;
    }
    var trailer: Hash = undefined;
    if (try file.readPositionalAll(io, &trailer, at) != trailer.len) return false;
    return std.mem.eql(u8, &trailer, &h.header_hash);
}

pub fn segmentName(buf: *[11]u8, number: u32) []const u8 {
    return std.fmt.bufPrint(buf, "{d:0>6}.pack", .{number}) catch unreachable;
}
pub fn segmentPath(buf: *[17]u8, number: u32) []const u8 {
    return std.fmt.bufPrint(buf, "packs/{d:0>6}.pack", .{number}) catch unreachable;
}
fn parseSegmentName(name: []const u8) ?u32 {
    if (name.len != 11 or !std.mem.endsWith(u8, name, ".pack")) return null;
    for (name[0..6]) |c| if (c < '0' or c > '9') return null;
    return std.fmt.parseInt(u32, name[0..6], 10) catch null;
}

/// Sorted, contiguous segment numbers of `packs/` (Corrupt on a foreign name or a gap).
fn listSegments(a: Allocator, io: Io, packs: Io.Dir) ![]u32 {
    var list: std.ArrayList(u32) = .empty;
    errdefer list.deinit(a);
    var it = packs.iterate();
    while (try it.next(io)) |entry| {
        const n = parseSegmentName(entry.name) orelse return error.Corrupt;
        if (entry.kind != .file) return error.Corrupt;
        try list.append(a, n);
    }
    std.mem.sort(u32, list.items, {}, std.sort.asc(u32));
    // Row R1: `packs/` may exist with no segment yet.
    if (list.items.len > 1) for (list.items[1..], 0..) |n, i| if (n != list.items[i] + 1) return error.Corrupt;
    return list.toOwnedSlice(a);
}

pub const TornTail = struct { segment: u32, offset: u64, bytes: u64 };

/// Test seam: the fault link the writer open uses (settle sync, staging removal); none in release.
pub var open_fault: faultio.Link = faultio.none;

pub const Pack = struct {
    allocator: Allocator,
    io: Io,
    sync: bool,
    segment_bytes: u64,
    /// Never held across I/O (3.1).
    mutex: Io.Mutex = .init,
    index: std.AutoHashMapUnmanaged(Hash, Loc) = .empty,
    /// `packs/` exists and its entry is durable.
    dir_ready: bool = false,
    /// Segment that takes the next frame at `end` (null = roll first).
    active: ?u32 = null,
    end: u64 = 0,
    next_seq: u64 = 1,
    next_segment: u32 = 0,
    /// A failed frame sync: the outcome is unknown, every later append is refused (2.4).
    poisoned: bool = false,
    /// Bytes after the last valid frame found at open (rows C2-C5); never read, never truncated.
    torn: ?TornTail = null,
    frames: u64 = 0,

    pub const Mode = enum { writer, read_only };

    /// Open scan (3.2). Returns null when `packs/` is absent and `create` is false.
    pub fn load(a: Allocator, io: Io, arena_dir: Io.Dir, mode: Mode, sync: bool, segment_bytes: u64, create: bool) !?*Pack {
        const packs = arena_dir.openDir(io, dir_name, .{ .iterate = true }) catch |err| switch (err) {
            error.FileNotFound => {
                if (!create) return null;
                const p = try a.create(Pack);
                p.* = .{ .allocator = a, .io = io, .sync = sync, .segment_bytes = segment_bytes };
                return p;
            },
            else => return err,
        };
        defer packs.close(io);
        const p = try a.create(Pack);
        p.* = .{ .allocator = a, .io = io, .sync = sync and mode == .writer, .segment_bytes = segment_bytes, .dir_ready = true };
        errdefer p.deinit();
        try p.scan(arena_dir, packs, mode);
        return p;
    }

    pub fn deinit(self: *Pack) void {
        self.index.deinit(self.allocator);
        self.allocator.destroy(self);
    }

    fn scan(self: *Pack, arena_dir: Io.Dir, packs: Io.Dir, mode: Mode) !void {
        const a = self.allocator;
        const io = self.io;
        var segments = try listSegments(a, io, packs);
        defer a.free(segments);
        var count = segments.len;
        // Row R2: a last segment no longer than its header with an invalid header is staging.
        if (count != 0) {
            var nb: [11]u8 = undefined;
            const last = segments[count - 1];
            const file = try packs.openFile(io, segmentName(&nb, last), .{});
            const size = (try file.stat(io)).size;
            var hb: [segment_header_bytes]u8 = undefined;
            const n = try file.readPositionalAll(io, &hb, 0);
            file.close(io);
            if (size <= segment_header_bytes and (n != hb.len or decodeSegmentHeader(&hb) == null)) {
                if (mode == .writer) {
                    try packs.deleteFile(io, segmentName(&nb, last));
                    if (self.sync) try faultio.syncDir(open_fault, io, packs, .directory_sync);
                }
                count -= 1;
            }
        }
        // Every segment header first: a sealed segment's end is judged by its successor (3.2).
        const headers = try a.alloc(SegmentHeader, count);
        defer a.free(headers);
        for (segments[0..count], headers) |number, *hd| {
            var nb: [11]u8 = undefined;
            const file = try packs.openFile(io, segmentName(&nb, number), .{});
            defer file.close(io);
            var hb: [segment_header_bytes]u8 = undefined;
            if (try file.readPositionalAll(io, &hb, 0) != hb.len) return error.Corrupt;
            hd.* = decodeSegmentHeader(&hb) orelse return error.Corrupt;
            if (hd.segment != number or hd.first_seq == 0) return error.Corrupt;
        }
        var expected: ?u64 = null;
        for (segments[0..count], headers, 0..) |number, hd, i| {
            const last = i + 1 == count;
            if (expected) |e| if (hd.first_seq != e) return error.Corrupt;
            var nb: [11]u8 = undefined;
            const file = try packs.openFile(io, segmentName(&nb, number), .{});
            defer file.close(io);
            const size = (try file.stat(io)).size;
            const next_first: ?u64 = if (last) null else headers[i + 1].first_seq;
            var walk = try walkSegment(a, io, file, size, hd.first_seq, next_first, self, number);
            defer walk.deinit(a);
            if (walk.damaged) return error.Corrupt;
            if (walk.tail) |t| self.torn = .{ .segment = number, .offset = t, .bytes = size - t };
            self.frames += walk.frames;
            expected = walk.next_seq;
            if (last) {
                self.next_segment = number + 1;
                if (walk.tail == null) {
                    self.active = number;
                    self.end = size;
                }
                // O1: frames that survived a process crash in the page cache become durable before
                // dedup may lean on them; the directory entry of the segment too (row R3).
                if (self.sync and mode == .writer) {
                    if (walk.frames != 0 or walk.tail != null) {
                        const rw = try packs.openFile(io, segmentName(&nb, number), .{ .mode = .read_write });
                        defer rw.close(io);
                        try faultio.sync(open_fault, io, rw, .file_sync);
                    }
                    try faultio.syncDir(open_fault, io, packs, .directory_sync);
                }
            }
        }
        self.next_seq = expected orelse 1;
        _ = arena_dir;
    }

    fn addRows(self: *Pack, segment: u32, off: u64, h: *const FrameHeader) !void {
        try self.index.ensureUnusedCapacity(self.allocator, @intCast(h.rows.len));
        var at = off + h.blobs_at;
        for (h.rows) |r| {
            // First valid copy wins; any valid copy serves the address (3.1).
            const gop = self.index.getOrPutAssumeCapacity(r.hash);
            if (!gop.found_existing) gop.value_ptr.* = .{ .segment = segment, .offset = at, .len = r.len };
            at += r.len;
        }
    }

    pub fn lookup(self: *Pack, hash: Hash) ?Loc {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.index.get(hash);
    }

    /// Reads and authenticates one packed blob (`Corrupt` on any mismatch or short read).
    pub fn readBlob(a: Allocator, io: Io, arena_dir: Io.Dir, loc: Loc, hash: Hash) ![]u8 {
        var pb: [17]u8 = undefined;
        const file = arena_dir.openFile(io, segmentPath(&pb, loc.segment), .{}) catch |err| switch (err) {
            error.FileNotFound => return error.Corrupt,
            else => return err,
        };
        defer file.close(io);
        const bytes = try a.alloc(u8, loc.len);
        errdefer a.free(bytes);
        if (try faultio.readAll(.arena, io, file, bytes, loc.offset) != bytes.len) return error.Corrupt;
        if (!std.mem.eql(u8, &multihash(bytes), &hash)) return error.Corrupt;
        return bytes;
    }

    /// Steps 3b-3d of 2.1: W1 one positional write of the whole frame at `end`, S1 one sync, then
    /// the frame's blobs become addressable. W1 failure: `end` and the index unchanged, the error
    /// returned. S1 failure: poisoned, `AppendOutcomeUnknown` (no second sync could be trusted).
    pub fn append(self: *Pack, arena_dir: Io.Dir, link: faultio.Link, ctx: Context, blobs: []const Blob) !void {
        if (self.poisoned) return error.AppendOutcomeUnknown;
        std.debug.assert(blobs.len != 0 and ctx.owner.len <= max_owner_bytes);
        const a = self.allocator;
        const io = self.io;
        const len = frameLen(ctx.owner.len, blobs);
        std.debug.assert(len <= max_frame_bytes);
        const frame = try a.alloc(u8, @intCast(len));
        defer a.free(frame);
        encodeFrame(frame, self.next_seq, ctx, blobs);
        // Memory first: nothing can fail between S1 and publication.
        {
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            try self.index.ensureUnusedCapacity(a, @intCast(blobs.len));
        }
        if (!self.dir_ready) {
            // R1: create `packs/`, make its entry durable before any segment lives in it.
            try faultio.boundary(link, .parent_create);
            try arena_dir.createDirPath(io, dir_name);
            if (self.sync) try faultio.syncDir(link, io, arena_dir, .directory_sync);
            self.dir_ready = true;
        }
        if (self.active == null or (self.end > segment_header_bytes and self.end + len > self.segment_bytes)) try self.roll(arena_dir, link);
        var pb: [17]u8 = undefined;
        const file = try arena_dir.openFile(io, segmentPath(&pb, self.active.?), .{ .mode = .read_write });
        defer file.close(io);
        try faultio.writeAs(link, io, file, .frame_write, .arena, frame, self.end);
        if (self.sync) faultio.sync(link, io, file, .file_sync) catch {
            self.poisoned = true;
            return error.AppendOutcomeUnknown;
        };
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        var at = self.end + frame.len - 34;
        {
            var sum: u64 = 0;
            for (blobs) |b| sum += b.bytes.len;
            at -= sum;
        }
        for (blobs) |b| {
            const gop = self.index.getOrPutAssumeCapacity(b.hash);
            if (!gop.found_existing) gop.value_ptr.* = .{ .segment = self.active.?, .offset = at, .len = @intCast(b.bytes.len) };
            at += b.bytes.len;
        }
        self.end += len;
        self.next_seq += 1;
        self.frames += 1;
    }

    /// Rows R2-R4: create the next segment, write and sync its header, then sync `packs/`. A frame
    /// goes into it only after all three returned. Any failure poisons the pack (fence): the open
    /// that follows decides by row R2/R3.
    fn roll(self: *Pack, arena_dir: Io.Dir, link: faultio.Link) !void {
        const io = self.io;
        const number = self.next_segment;
        if (number > 999_999) return error.LogLimitExceeded;
        const packs = try arena_dir.openDir(io, dir_name, .{});
        defer packs.close(io);
        var nb: [11]u8 = undefined;
        const name = segmentName(&nb, number);
        const file = try packs.createFile(io, name, .{ .exclusive = true, .read = true, .permissions = .fromMode(0o600) });
        defer file.close(io);
        const header = encodeSegmentHeader(number, self.next_seq);
        errdefer self.poisoned = true;
        try faultio.writeAs(link, io, file, .metadata_write, .arena, &header, 0);
        if (self.sync) {
            try faultio.sync(link, io, file, .metadata_sync);
            try faultio.syncDir(link, io, packs, .directory_sync);
        }
        self.active = number;
        self.end = segment_header_bytes;
        self.next_segment = number + 1;
    }

    /// Every packed address (for `Arena.inventory`).
    pub fn addresses(self: *Pack, a: Allocator) ![]Hash {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const out = try a.alloc(Hash, self.index.count());
        var it = self.index.keyIterator();
        var i: usize = 0;
        while (it.next()) |k| : (i += 1) out[i] = k.*;
        return out;
    }
};

/// True when a frame header that passes rules 1 and 2 with `seq >= min_seq` starts anywhere in
/// `(off, size)`: an acknowledged frame after damage, never the debris of one torn append.
fn validFrameAfter(a: Allocator, io: Io, file: Io.File, off: u64, size: u64, min_seq: u64) !bool {
    const span = size - off;
    if (span > segment_limit + max_frame_bytes) return true; // far beyond one torn frame
    const bytes = try a.alloc(u8, @intCast(span));
    defer a.free(bytes);
    if (try file.readPositionalAll(io, bytes, off) != bytes.len) return error.Corrupt;
    var i: usize = 1;
    while (std.mem.indexOfPos(u8, bytes, i, frame_magic)) |at| : (i = at + 1) {
        const h = (try readFrameHeader(a, io, file, off + at, size)) orelse continue;
        defer h.deinit(a);
        if (h.seq >= min_seq) return true;
    }
    return false;
}

/// One segment walk, shared by the open scan and the offline check (rules of 3.2 and 2.4):
/// frames are header-checked (rules 1, 2, seq continuity) in order. The frame that ends the walk is
/// decided by the successor: in the last segment a frame adjacent to the end of the file is fully
/// validated (an invalid one is a torn tail); in a sealed segment the next segment's `first_seq`
/// says whether the writer acknowledged it (`== seq + 1`: kept, its blobs are verified on read) or
/// rolled past it as torn (`== seq`: it must be invalid, else damage). Any valid frame header after
/// the first invalid byte is damage inside the acknowledged region. `full` validates every frame.
const Walk = struct {
    frames: u64 = 0,
    next_seq: u64,
    tail: ?u64 = null,
    damaged: bool = false,
    damage_offset: u64 = 0,
    damage: []const u8 = "",
    infos: std.ArrayList(FrameInfo) = .empty,
    torn_header: ?FrameInfo = null,
    blobs: u64 = 0,
    fn deinit(self: *Walk, a: Allocator) void {
        self.infos.deinit(a);
    }
    fn fail(self: *Walk, off: u64, why: []const u8) void {
        self.damaged = true;
        self.damage_offset = off;
        self.damage = why;
    }
};

fn walkSegment(a: Allocator, io: Io, file: Io.File, size: u64, first_seq: u64, next_first: ?u64, sink: ?*Pack, number: u32) !Walk {
    return walkSegmentMode(a, io, file, size, first_seq, next_first, sink, number, false);
}

fn walkSegmentMode(a: Allocator, io: Io, file: Io.File, size: u64, first_seq: u64, next_first: ?u64, sink: ?*Pack, number: u32, full: bool) !Walk {
    var w: Walk = .{ .next_seq = first_seq };
    errdefer w.deinit(a);
    var off: u64 = segment_header_bytes;
    var pending: ?struct { off: u64, h: FrameHeader } = null;
    defer if (pending) |p| p.h.deinit(a);
    while (off < size) {
        const h = (try readFrameHeader(a, io, file, off, size)) orelse break;
        if (h.seq != w.next_seq) {
            h.deinit(a);
            break;
        }
        if (full and off + h.frame_len < size and !try frameBodyValid(a, io, file, off, &h)) {
            // A frame followed by more frames must be whole (rules 3, 4).
            w.fail(off, "frame valid (rules 3-4)");
            h.deinit(a);
            return w;
        }
        if (pending) |p| {
            try keep(a, &w, sink, number, p.off, &p.h);
            p.h.deinit(a);
        }
        pending = .{ .off = off, .h = h };
        w.next_seq += 1;
        off += h.frame_len;
    }
    if (pending) |p| {
        pending = null;
        defer p.h.deinit(a);
        const adjacent = p.off + p.h.frame_len == size;
        const decide_by_body = if (next_first) |nf| blk: {
            if (nf == w.next_seq) break :blk full; // acknowledged: kept
            if (nf + 1 == w.next_seq) break :blk true; // the writer rolled past it as torn
            w.fail(p.off, "segment first_seq contiguous");
            return w;
        } else adjacent or full;
        const valid = !decide_by_body or try frameBodyValid(a, io, file, p.off, &p.h);
        if (valid) {
            if (next_first) |nf| if (nf + 1 == w.next_seq) {
                w.fail(p.off, "a whole frame the writer rolled past");
                return w;
            };
            try keep(a, &w, sink, number, p.off, &p.h);
        } else {
            if (next_first) |nf| if (nf == w.next_seq) {
                w.fail(p.off, "acknowledged frame valid (rules 3-4)");
                return w;
            };
            if (!adjacent) {
                w.fail(p.off, "frame valid (rules 3-4)");
                return w;
            }
            w.torn_header = info(number, p.off, &p.h);
            w.next_seq -= 1;
            off = p.off;
        }
    }
    if (off < size) {
        if (try validFrameAfter(a, io, file, off, size, w.next_seq)) {
            w.fail(off, "frames valid up to the tail");
            return w;
        }
        w.tail = off;
    }
    return w;
}

fn keep(a: Allocator, w: *Walk, sink: ?*Pack, number: u32, off: u64, h: *const FrameHeader) !void {
    if (sink) |p| try p.addRows(number, off, h) else try w.infos.append(a, info(number, off, h));
    w.frames += 1;
    w.blobs += h.rows.len;
}

// ---- offline check (3.4) ---------------------------------------------------------------------------

pub const FrameInfo = struct {
    segment: u32,
    offset: u64,
    seq: u64,
    owner_buf: [max_owner_bytes]u8,
    owner_len: u8,
    version: u64,
    root: Hash,
    blobs: u32,
    pub fn owner(self: *const FrameInfo) []const u8 {
        return self.owner_buf[0..self.owner_len];
    }
};

pub const Failure = struct { segment: u32, offset: u64, invariant: []const u8 };

pub const CheckReport = struct {
    present: bool = false,
    segments: u32 = 0,
    frames: std.ArrayList(FrameInfo) = .empty,
    blobs: u64 = 0,
    torn_tails: std.ArrayList(TornTail) = .empty,
    /// Header of the torn frame when its header still parses (for the receipt match of 3.4).
    torn_headers: std.ArrayList(FrameInfo) = .empty,
    staging: u32 = 0,
    failure: ?Failure = null,
    pub fn deinit(self: *CheckReport, a: Allocator) void {
        self.frames.deinit(a);
        self.torn_tails.deinit(a);
        self.torn_headers.deinit(a);
    }
};

fn info(segment: u32, off: u64, h: *const FrameHeader) FrameInfo {
    return .{ .segment = segment, .offset = off, .seq = h.seq, .owner_buf = h.owner_buf, .owner_len = h.owner_len, .version = h.version, .root = h.root, .blobs = @intCast(h.rows.len) };
}

/// Read-only check of every segment and every frame (full validity, rules 1-4); never writes.
pub fn check(a: Allocator, io: Io, arena_dir: Io.Dir) !CheckReport {
    var r: CheckReport = .{};
    errdefer r.deinit(a);
    const packs = arena_dir.openDir(io, dir_name, .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => return r,
        else => return err,
    };
    defer packs.close(io);
    r.present = true;
    const segments = listSegments(a, io, packs) catch |err| switch (err) {
        error.Corrupt => {
            r.failure = .{ .segment = 0, .offset = 0, .invariant = "segment names contiguous" };
            return r;
        },
        else => return err,
    };
    defer a.free(segments);
    var headers: std.ArrayList(?SegmentHeader) = .empty;
    defer headers.deinit(a);
    for (segments, 0..) |number, i| {
        var nb: [11]u8 = undefined;
        const file = try packs.openFile(io, segmentName(&nb, number), .{});
        defer file.close(io);
        const size = (try file.stat(io)).size;
        var hb: [segment_header_bytes]u8 = undefined;
        const n = try file.readPositionalAll(io, &hb, 0);
        const header = if (n == hb.len) decodeSegmentHeader(&hb) else null;
        if (header == null and i + 1 == segments.len and size <= segment_header_bytes) {
            r.staging += 1; // row R2: unacknowledged staging, never holds a frame
            break;
        }
        const hd = header orelse {
            r.failure = .{ .segment = number, .offset = 0, .invariant = "segment header valid" };
            return r;
        };
        if (hd.segment != number or hd.first_seq == 0) {
            r.failure = .{ .segment = number, .offset = 0, .invariant = "segment number" };
            return r;
        }
        try headers.append(a, hd);
    }
    var expected: ?u64 = null;
    for (headers.items, 0..) |maybe, i| {
        const hd = maybe.?;
        const number = segments[i];
        if (expected != null and hd.first_seq != expected.?) {
            r.failure = .{ .segment = number, .offset = 0, .invariant = "segment first_seq contiguous" };
            return r;
        }
        var nb: [11]u8 = undefined;
        const file = try packs.openFile(io, segmentName(&nb, number), .{});
        defer file.close(io);
        const size = (try file.stat(io)).size;
        const next_first: ?u64 = if (i + 1 == headers.items.len) null else headers.items[i + 1].?.first_seq;
        var w = try walkSegmentMode(a, io, file, size, hd.first_seq, next_first, null, number, true);
        defer w.deinit(a);
        r.segments += 1;
        try r.frames.appendSlice(a, w.infos.items);
        r.blobs += w.blobs;
        if (w.torn_header) |t| try r.torn_headers.append(a, t);
        if (w.damaged) {
            r.failure = .{ .segment = number, .offset = w.damage_offset, .invariant = w.damage };
            return r;
        }
        if (w.tail) |t| try r.torn_tails.append(a, .{ .segment = number, .offset = t, .bytes = size - t });
        expected = w.next_seq;
    }
    return r;
}

// ---- unit tests ------------------------------------------------------------------------------------

const testing = std.testing;

test "arena pack: segment header and frame round-trip, every byte of the header is bound" {
    const sh = encodeSegmentHeader(7, 42);
    try testing.expectEqual(SegmentHeader{ .segment = 7, .first_seq = 42 }, decodeSegmentHeader(&sh).?);
    for (0..sh.len) |i| {
        var bad = sh;
        bad[i] ^= 1;
        try testing.expect(decodeSegmentHeader(&bad) == null);
    }
    const a = testing.allocator;
    const b1 = "one";
    const b2 = "second blob";
    const blobs = [_]Blob{ .{ .hash = multihash(b1), .bytes = b1 }, .{ .hash = multihash(b2), .bytes = b2 } };
    const ctx: Context = .{ .owner = "ns", .version = 9, .base = multihash("b"), .root = multihash("r") };
    const frame = try a.alloc(u8, @intCast(frameLen(2, &blobs)));
    defer a.free(frame);
    encodeFrame(frame, 5, ctx, &blobs);
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const file = try tmp.dir.createFile(testing.io, "f", .{ .read = true });
    defer file.close(testing.io);
    try file.writePositionalAll(testing.io, frame, 0);
    const h = (try readFrameHeader(a, testing.io, file, 0, frame.len)).?;
    defer h.deinit(a);
    try testing.expectEqual(@as(u64, 5), h.seq);
    try testing.expectEqualStrings("ns", h.owner());
    try testing.expectEqual(@as(u64, 9), h.version);
    try testing.expectEqualSlices(u8, &ctx.root, &h.root);
    try testing.expect(try frameBodyValid(a, testing.io, file, 0, &h));
    // A cut anywhere fails rule 1, 2, 3 or 4; a flipped blob byte fails rule 3.
    for (1..frame.len) |cut| {
        if (try readFrameHeader(a, testing.io, file, 0, cut)) |hc| {
            defer hc.deinit(a);
            try testing.expect(false);
        }
    }
    var bad = try a.dupe(u8, frame);
    defer a.free(bad);
    bad[@intCast(h.blobs_at)] ^= 1;
    try file.writePositionalAll(testing.io, bad, 0);
    try testing.expect(!try frameBodyValid(a, testing.io, file, 0, &h));
}
