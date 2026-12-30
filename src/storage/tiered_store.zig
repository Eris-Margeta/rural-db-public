//! Barrier store: an arena and a receipt log opened with sync off, plus one
//! explicit `barrier()` that turns every SOFT landing so far into a HARD one.
//!
//! SOFT landing: the operation returned; its bytes are in the page cache (RAM)
//! and survive a process crash, but not a power loss.
//! HARD landing: a barrier covering the operation completed; its bytes are on
//! disk and survive a power loss.
//!
//! The barrier fsyncs, in this order: dirty blobs, dirty shard directories and
//! the arena directory, the touched log segments, node directories and the log
//! directory, the heads file, the store root; then it durably publishes a
//! watermark record (per node: segment, offset, seq, chain hash; plus a heads
//! snapshot and its digest) through write, fsync, rename and directory fsync.
//!
//! `recover()` runs before every open. It never touches anything at or below
//! the watermark. Above it, it cuts each node's log back to the longest valid
//! chain, deletes blobs whose BLAKE3 no longer matches their name, removes
//! temp leftovers, and restores the watermark's heads snapshot when the heads
//! file is damaged or names an object that is not present.
//! See the tests beside this file.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const arena_mod = @import("arena.zig");
const rlog = @import("receipt_log.zig");
const codec = @import("frame.zig");
const faultio = @import("grove_fault_io.zig");

pub const Hash = arena_mod.Hash;
pub const Arena = arena_mod.Arena;
pub const ReceiptLog = rlog.ReceiptLog;

pub const watermark_name = "WATERMARK";
pub const watermark_temp = "WATERMARK.tmp";
pub const watermark_magic = "RTIERWM1";
const max_watermark_bytes: u64 = 128 * 1024 * 1024;
const max_heads_bytes: usize = 64 * 1024 * 1024 + 48;
const hj = rlog.heads_journal;
const max_entries: u32 = 1 << 20;

pub const Error = error{ Corrupt, HardLandingLost, Poisoned };

pub const Options = struct {
    segment_bytes: u64 = 64 * 1024 * 1024,
    max_payload: usize = 3 << 20,
    max_blob_bytes: u64 = 256 * 1024 * 1024,
    /// Verify every blob during recovery instead of only blobs whose mtime is
    /// at or after the watermark's start (minus `mtime_slack_ns`). Use it after
    /// the wall clock may have jumped backwards.
    verify_all_blobs: bool = false,
    mtime_slack_ns: i64 = 2 * std.time.ns_per_s,
};

/// One node's HARD position: everything up to (segment, offset) is on disk.
pub const Entry = struct { node: []u8, segment: u32, offset: u64, seq: u64, hash: Hash };

pub const Watermark = struct {
    barrier: u64 = 0,
    /// Wall clock when the barrier began; blobs written later are SOFT.
    started_ns: i64 = 0,
    entries: []Entry = &.{},
    /// RHEADS02 bytes of log/heads.bin at the barrier, empty when there was none.
    heads: []u8 = &.{},
    heads_digest: [32]u8 = empty_digest,

    pub fn deinit(self: *Watermark, a: Allocator) void {
        for (self.entries) |e| a.free(e.node);
        a.free(self.entries);
        a.free(self.heads);
        self.* = .{};
    }
    pub fn find(self: *const Watermark, node: []const u8) ?Entry {
        for (self.entries) |e| if (std.mem.eql(u8, e.node, node)) return e;
        return null;
    }
};
const empty_digest: [32]u8 = blk: {
    @setEvalBranchQuota(10_000);
    var d: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("", &d, .{});
    break :blk d;
};

pub fn encodeWatermark(a: Allocator, wm: Watermark) ![]u8 {
    var total: usize = watermark_magic.len + 8 + 8 + 4 + 4 + 32 + 32 + wm.heads.len;
    for (wm.entries) |e| total += 2 + e.node.len + 4 + 8 + 8 + 34;
    const out = try a.alloc(u8, total);
    errdefer a.free(out);
    var w: usize = 0;
    @memcpy(out[0..8], watermark_magic);
    w = 8;
    std.mem.writeInt(u64, out[w..][0..8], wm.barrier, .little);
    w += 8;
    std.mem.writeInt(i64, out[w..][0..8], wm.started_ns, .little);
    w += 8;
    std.mem.writeInt(u32, out[w..][0..4], @intCast(wm.entries.len), .little);
    w += 4;
    for (wm.entries) |e| {
        std.mem.writeInt(u16, out[w..][0..2], @intCast(e.node.len), .little);
        w += 2;
        @memcpy(out[w..][0..e.node.len], e.node);
        w += e.node.len;
        std.mem.writeInt(u32, out[w..][0..4], e.segment, .little);
        w += 4;
        std.mem.writeInt(u64, out[w..][0..8], e.offset, .little);
        w += 8;
        std.mem.writeInt(u64, out[w..][0..8], e.seq, .little);
        w += 8;
        @memcpy(out[w..][0..34], &e.hash);
        w += 34;
    }
    std.mem.writeInt(u32, out[w..][0..4], @intCast(wm.heads.len), .little);
    w += 4;
    @memcpy(out[w..][0..wm.heads.len], wm.heads);
    w += wm.heads.len;
    std.crypto.hash.sha2.Sha256.hash(wm.heads, out[w..][0..32], .{});
    w += 32;
    std.crypto.hash.sha2.Sha256.hash(out[0..w], out[w..][0..32], .{});
    w += 32;
    std.debug.assert(w == total);
    return out;
}

/// Hostile-input safe: every length is bounded, entries must be strictly
/// sorted and valid, and both digests must match.
pub fn decodeWatermark(a: Allocator, bytes: []const u8) !Watermark {
    const fixed = watermark_magic.len + 8 + 8 + 4 + 4 + 32 + 32;
    if (bytes.len < fixed or bytes.len > max_watermark_bytes) return error.Corrupt;
    if (!std.mem.eql(u8, bytes[0..8], watermark_magic)) return error.Corrupt;
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes[0 .. bytes.len - 32], &digest, .{});
    if (!std.mem.eql(u8, &digest, bytes[bytes.len - 32 ..])) return error.Corrupt;
    const body = bytes[0 .. bytes.len - 32];
    var r: usize = 8;
    var wm: Watermark = .{};
    wm.barrier = std.mem.readInt(u64, body[r..][0..8], .little);
    r += 8;
    wm.started_ns = std.mem.readInt(i64, body[r..][0..8], .little);
    r += 8;
    const count = std.mem.readInt(u32, body[r..][0..4], .little);
    r += 4;
    if (count > max_entries or count > (body.len - r) / (2 + 1 + 4 + 8 + 8 + 34)) return error.Corrupt;
    const entries = try a.alloc(Entry, count);
    var filled: usize = 0;
    errdefer {
        for (entries[0..filled]) |e| a.free(e.node);
        a.free(entries);
    }
    for (entries) |*e| {
        if (body.len - r < 2) return error.Corrupt;
        const len = std.mem.readInt(u16, body[r..][0..2], .little);
        r += 2;
        if (body.len - r < @as(usize, len) + 4 + 8 + 8 + 34) return error.Corrupt;
        const name = body[r..][0..len];
        rlog.validateNode(name) catch return error.Corrupt;
        if (filled != 0 and std.mem.order(u8, entries[filled - 1].node, name) != .lt) return error.Corrupt;
        r += len;
        const segment = std.mem.readInt(u32, body[r..][0..4], .little);
        const offset = std.mem.readInt(u64, body[r + 4 ..][0..8], .little);
        const seq = std.mem.readInt(u64, body[r + 12 ..][0..8], .little);
        if (segment == 0 or segment > 999999 or offset == 0 or seq == 0) return error.Corrupt;
        e.* = .{ .node = try a.dupe(u8, name), .segment = segment, .offset = offset, .seq = seq, .hash = body[r + 20 ..][0..34].* };
        filled += 1;
        r += 4 + 8 + 8 + 34;
    }
    if (body.len - r < 4 + 32) return error.Corrupt;
    const heads_len = std.mem.readInt(u32, body[r..][0..4], .little);
    r += 4;
    if (heads_len > max_heads_bytes or body.len - r != @as(usize, heads_len) + 32) return error.Corrupt;
    const heads = body[r..][0..heads_len];
    std.crypto.hash.sha2.Sha256.hash(heads, &digest, .{});
    if (!std.mem.eql(u8, &digest, body[r + heads_len ..][0..32])) return error.Corrupt;
    if (heads_len != 0) {
        var parsed = rlog.decodeHeads(a, heads) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => return error.Corrupt,
        };
        parsed.deinit();
    }
    wm.heads = try a.dupe(u8, heads);
    wm.heads_digest = digest;
    wm.entries = entries;
    return wm;
}

/// Reads the published watermark; a missing file is the empty watermark.
pub fn readWatermark(a: Allocator, io: Io, root: Io.Dir) !Watermark {
    const bytes = (try readSmall(a, io, root, watermark_name, max_watermark_bytes)) orelse return .{};
    defer a.free(bytes);
    return decodeWatermark(a, bytes);
}

fn readSmall(a: Allocator, io: Io, dir: Io.Dir, name: []const u8, cap: u64) !?[]u8 {
    const file = dir.openFile(io, name, .{}) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer file.close(io);
    const size = (try file.stat(io)).size;
    if (size > cap) return error.Corrupt;
    const bytes = try a.alloc(u8, @intCast(size));
    errdefer a.free(bytes);
    if (try faultio.readAll(.heads, io, file, bytes, 0) != bytes.len) return error.Corrupt;
    return bytes;
}

fn hexName(hash: Hash) [68]u8 {
    return arena_mod.hexName(hash);
}
fn shardName(hash: Hash) [2]u8 {
    const hex = hexName(hash);
    return hex[4..6].*;
}
fn segmentName(buf: *[14]u8, number: u32) []const u8 {
    return std.fmt.bufPrint(buf, "seg-{d:0>6}.log", .{number}) catch unreachable;
}
fn parseSegmentName(name: []const u8) ?u32 {
    if (name.len != 14 or !std.mem.startsWith(u8, name, "seg-") or !std.mem.endsWith(u8, name, ".log")) return null;
    for (name[4..10]) |c| if (c < '0' or c > '9') return null;
    const n = std.fmt.parseInt(u32, name[4..10], 10) catch return null;
    return if (n == 0) null else n;
}
fn isBlobName(name: []const u8) bool {
    if (name.len != 68 or !std.mem.startsWith(u8, name, "1e20")) return false;
    for (name) |c| switch (c) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}
fn isShardName(name: []const u8) bool {
    if (name.len != 2) return false;
    for (name) |c| switch (c) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}
fn deleteIfPresent(io: Io, dir: Io.Dir, name: []const u8) !bool {
    dir.deleteFile(io, name) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    return true;
}
fn nowNs(io: Io) i64 {
    const ns = Io.Timestamp.now(io, .real).nanoseconds;
    return std.math.cast(i64, ns) orelse std.math.maxInt(i64);
}

/// Durable replace: temp write, fsync, rename, directory fsync.
fn publish(link: faultio.Link, io: Io, dir: Io.Dir, temp: []const u8, name: []const u8, bytes: []const u8) !void {
    const file = try dir.createFile(io, temp, .{ .truncate = true, .permissions = .fromMode(0o600) });
    {
        defer file.close(io);
        try faultio.write(link, io, file, .metadata_write, bytes, 0);
        try faultio.sync(link, io, file, .metadata_sync);
    }
    try faultio.rename(link, io, dir, temp, name, false);
    try faultio.syncDir(link, io, dir, .publication_sync);
}

pub const Recovery = struct {
    barrier: u64 = 0,
    nodes_scanned: u64 = 0,
    /// Valid SOFT receipts kept above the watermark.
    receipts_kept: u64 = 0,
    bytes_cut: u64 = 0,
    segments_removed: u64 = 0,
    blobs_checked: u64 = 0,
    blobs_removed: u64 = 0,
    temps_removed: u64 = 0,
    heads_restored: bool = false,
};

/// Recovery before open. Idempotent; safe to rerun after a crash inside it.
pub fn recover(a: Allocator, io: Io, root: Io.Dir, options: Options) !Recovery {
    return recoverLinked(a, io, root, options, faultio.none);
}

/// Test only: recovery with the frozen fault hook attached to its own steps.
pub fn recoverWithFaults(a: Allocator, io: Io, root: Io.Dir, options: Options, comptime f: type, hook: *const f.FaultHook) !Recovery {
    if (!builtin.is_test) @compileError("test only");
    var state: faultio.State = .{};
    state.attach(f, hook);
    return recoverLinked(a, io, root, options, faultio.link(&state));
}

fn recoverLinked(a: Allocator, io: Io, root: Io.Dir, options: Options, link: faultio.Link) !Recovery {
    var report: Recovery = .{};
    var wm = try readWatermark(a, io, root);
    defer wm.deinit(a);
    report.barrier = wm.barrier;
    if (try deleteIfPresent(io, root, watermark_temp)) {
        report.temps_removed += 1;
        try faultio.syncDir(link, io, root, .roll_directory_sync);
    }
    try recoverLog(a, io, root, &wm, options, link, &report);
    try recoverArena(io, root, &wm, options, link, &report);
    try recoverHeads(a, io, root, &wm, link, &report);
    return report;
}

fn openOptionalDir(io: Io, dir: Io.Dir, name: []const u8, iterate: bool) !?Io.Dir {
    return dir.openDir(io, name, .{ .iterate = iterate }) catch |err| switch (err) {
        error.FileNotFound => null,
        else => err,
    };
}

fn recoverLog(a: Allocator, io: Io, root: Io.Dir, wm: *const Watermark, options: Options, link: faultio.Link, report: *Recovery) !void {
    const log = (try openOptionalDir(io, root, "log", true)) orelse {
        for (wm.entries) |_| return error.HardLandingLost;
        return;
    };
    defer log.close(io);
    var names: std.ArrayList([]u8) = .empty;
    defer {
        for (names.items) |n| a.free(n);
        names.deinit(a);
    }
    var it = log.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .directory) continue;
        rlog.validateNode(entry.name) catch continue;
        const owned = try a.dupe(u8, entry.name);
        names.append(a, owned) catch |err| {
            a.free(owned);
            return err;
        };
    }
    for (wm.entries) |e| {
        var found = false;
        for (names.items) |n| found = found or std.mem.eql(u8, n, e.node);
        if (!found) return error.HardLandingLost;
    }
    std.mem.sort([]u8, names.items, {}, struct {
        fn less(_: void, x: []u8, y: []u8) bool {
            return std.mem.order(u8, x, y) == .lt;
        }
    }.less);
    var changed = false;
    for (names.items) |name| {
        const start: Entry = wm.find(name) orelse .{ .node = name, .segment = 1, .offset = 0, .seq = 0, .hash = rlog.genesis };
        const node = try log.openDir(io, name, .{ .iterate = true });
        defer node.close(io);
        if (try cutNode(a, io, node, start, options, link, report)) changed = true;
        report.nodes_scanned += 1;
    }
    if (changed) try faultio.syncDir(link, io, log, .roll_directory_sync);
}

/// Returns true when the node directory changed.
fn cutNode(a: Allocator, io: Io, node: Io.Dir, start: Entry, options: Options, link: faultio.Link, report: *Recovery) !bool {
    var present: std.ArrayList(u32) = .empty;
    defer present.deinit(a);
    var it = node.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .file) continue;
        if (parseSegmentName(entry.name)) |n| try present.append(a, n);
    }
    std.mem.sort(u32, present.items, {}, std.sort.asc(u32));
    const has = struct {
        fn has(list: []const u32, n: u32) bool {
            return std.sort.binarySearch(u32, list, n, struct {
                fn cmp(key: u32, item: u32) std.math.Order {
                    return std.math.order(key, item);
                }
            }.cmp) != null;
        }
    }.has;
    // The HARD prefix must be fully present.
    if (start.seq != 0) {
        var s: u32 = 1;
        while (s <= start.segment) : (s += 1) if (!has(present.items, s)) return error.HardLandingLost;
        var name_buf: [14]u8 = undefined;
        const stat = try node.statFile(io, segmentName(&name_buf, start.segment), .{});
        if (stat.size < start.offset) return error.HardLandingLost;
    }
    var seg = start.segment;
    var off = start.offset;
    var seq = start.seq;
    var hash = start.hash;
    var cut_seg = seg;
    var cut_off = off;
    var cut_size: u64 = 0; // size of cut_seg before cutting
    walk: while (true) {
        var name_buf: [14]u8 = undefined;
        const file = node.openFile(io, segmentName(&name_buf, seg), .{}) catch |err| switch (err) {
            error.FileNotFound => {
                cut_seg = seg;
                cut_off = 0;
                cut_size = 0;
                break :walk;
            },
            else => return err,
        };
        defer file.close(io);
        const size = (try file.stat(io)).size;
        while (off < size) {
            if (try nextFrame(a, io, file, off, size, seq, hash, options)) |next| {
                seq = next.seq;
                hash = next.hash;
                off += next.len;
                report.receipts_kept += 1;
            } else {
                cut_seg = seg;
                cut_off = off;
                cut_size = size;
                break :walk;
            }
        }
        // Reached the end cleanly: continue only into an immediately following segment.
        if (seg < 999999 and has(present.items, seg + 1)) {
            seg += 1;
            off = 0;
            continue;
        }
        cut_seg = seg;
        cut_off = size;
        cut_size = size;
        break;
    }
    var changed = false;
    var name_buf: [14]u8 = undefined;
    if (cut_off < cut_size) {
        try faultio.boundary(link, .truncate);
        const file = try node.openFile(io, segmentName(&name_buf, cut_seg), .{ .mode = .read_write });
        defer file.close(io);
        try file.setLength(io, cut_off);
        try faultio.sync(link, io, file, .truncate_sync);
        report.bytes_cut += cut_size - cut_off;
        changed = true;
    }
    // Remove every later segment (from the highest down, so a crash here
    // never leaves a gap below a surviving segment), then an empty cut
    // segment above the HARD position.
    var i = present.items.len;
    while (i > 0) {
        i -= 1;
        const n = present.items[i];
        const empty_above = n == cut_seg and cut_off == 0 and n > start.segment;
        if (n <= cut_seg and !empty_above) break;
        try faultio.boundary(link, .roll_remove);
        _ = try deleteIfPresent(io, node, segmentName(&name_buf, n));
        report.segments_removed += 1;
        changed = true;
    }
    if (changed) try faultio.syncDir(link, io, node, .roll_directory_sync);
    return changed;
}

const Next = struct { seq: u64, hash: Hash, len: u64 };
/// One valid frame continuing the chain at `offset`, or null at a tear.
fn nextFrame(a: Allocator, io: Io, file: Io.File, offset: u64, size: u64, seq: u64, hash: Hash, options: Options) !?Next {
    const remaining = size - offset;
    if (remaining < codec.header_size) return null;
    var header: [codec.header_size]u8 = undefined;
    if (try faultio.readAll(.log, io, file, &header, offset) != header.len) return null;
    const fields = codec.inspectHeader(&header, options.max_payload) catch return null;
    const length = codec.header_size + @as(u64, fields.payload_length);
    if (fields.kind != .transaction or fields.sequence != seq +% 1 or remaining < length) return null;
    const bytes = try a.alloc(u8, @intCast(length));
    defer a.free(bytes);
    if (try faultio.readAll(.log, io, file, bytes, offset) != bytes.len) return null;
    const framed = codec.decode(bytes, options.max_payload) catch return null;
    const decoded = rlog.decode(framed.frame.payload) catch return null;
    const r = decoded.receipt;
    if (framed.frame.sequence != r.seq or decoded.consumed != framed.frame.payload.len) return null;
    if (!rlog.verifyNext(seq, hash, r)) return null;
    return .{ .seq = r.seq, .hash = r.hash, .len = length };
}

fn recoverArena(io: Io, root: Io.Dir, wm: *const Watermark, options: Options, link: faultio.Link, report: *Recovery) !void {
    const arena = (try openOptionalDir(io, root, "arena", true)) orelse return;
    defer arena.close(io);
    const cutoff: i64 = if (wm.barrier == 0 or options.verify_all_blobs) std.math.minInt(i64) else wm.started_ns -| options.mtime_slack_ns;
    var root_changed = false;
    var it = arena.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind == .file and Arena.isOrphanTempName(entry.name)) {
            try faultio.boundary(link, .roll_remove);
            if (try deleteIfPresent(io, arena, entry.name)) report.temps_removed += 1;
            root_changed = true;
            continue;
        }
        if (entry.kind != .directory or !isShardName(entry.name)) continue;
        const shard = try arena.openDir(io, entry.name, .{ .iterate = true });
        defer shard.close(io);
        var shard_changed = false;
        var blobs = shard.iterate();
        while (try blobs.next(io)) |blob| {
            if (blob.kind != .file or !isBlobName(blob.name)) continue;
            if (!std.mem.eql(u8, blob.name[4..6], entry.name)) continue;
            const file = try shard.openFile(io, blob.name, .{});
            const stat = file.stat(io) catch |err| {
                file.close(io);
                return err;
            };
            const mtime = std.math.cast(i64, stat.mtime.nanoseconds) orelse std.math.maxInt(i64);
            if (mtime < cutoff) {
                file.close(io);
                continue;
            }
            report.blobs_checked += 1;
            const good = blobMatches(io, file, stat.size, blob.name, options) catch false;
            file.close(io);
            if (good) continue;
            try faultio.boundary(link, .roll_remove);
            if (try deleteIfPresent(io, shard, blob.name)) report.blobs_removed += 1;
            shard_changed = true;
        }
        if (shard_changed) {
            try faultio.syncDir(link, io, shard, .roll_directory_sync);
            root_changed = true;
        }
    }
    if (root_changed) try faultio.syncDir(link, io, arena, .roll_directory_sync);
}

/// True when the content hashes to the name, or the file is an arena
/// redaction record (not ours to judge).
fn blobMatches(io: Io, file: Io.File, size: u64, name: []const u8, options: Options) !bool {
    if (size > options.max_blob_bytes) return false;
    var hasher = std.crypto.hash.Blake3.init(.{});
    var buffer: [64 * 1024]u8 = undefined;
    var offset: u64 = 0;
    while (offset < size) {
        const want: usize = @intCast(@min(@as(u64, buffer.len), size - offset));
        const got = try faultio.readAll(.arena, io, file, buffer[0..want], offset);
        if (got != want) return false;
        if (offset == 0 and want >= 8 and std.mem.startsWith(u8, buffer[0..want], "RGRV0002")) return true;
        hasher.update(buffer[0..want]);
        offset += want;
    }
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    var expect: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&expect, name[4..]) catch return false;
    return std.mem.eql(u8, &digest, &expect);
}

fn blobPresent(io: Io, root: Io.Dir, hash: Hash) !bool {
    var path: [71]u8 = undefined;
    const hex = hexName(hash);
    path[0..2].* = hex[4..6].*;
    path[2] = '/';
    path[3..].* = hex;
    var arena = (try openOptionalDir(io, root, "arena", false)) orelse return false;
    defer arena.close(io);
    _ = arena.statFile(io, &path, .{}) catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return false,
        else => return err,
    };
    return true;
}

fn recoverHeads(a: Allocator, io: Io, root: Io.Dir, wm: *const Watermark, link: faultio.Link, report: *Recovery) !void {
    const log = (try openOptionalDir(io, root, "log", false)) orelse {
        if (wm.heads.len != 0) return error.HardLandingLost;
        return;
    };
    defer log.close(io);
    if (try deleteIfPresent(io, log, "heads.bin.tmp")) report.temps_removed += 1;
    const current = readSmall(a, io, log, "heads.bin", max_heads_bytes) catch |err| switch (err) {
        error.Corrupt => null,
        else => return err,
    };
    defer if (current) |c| a.free(c);
    // RS-02: current heads are the base image plus the heads journal.
    const journal = readSmall(a, io, log, hj.journal_name, hj.max_journal_bytes) catch |err| switch (err) {
        error.Corrupt => null,
        else => return err,
    };
    defer if (journal) |j| a.free(j);
    const journal_present = journal != null or try fileExists(io, log, hj.journal_name);
    const sound = if (current) |bytes| sound: {
        if (journal_present and journal == null) break :sound false;
        var heads = hj.materialize(a, bytes, journal) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => break :sound false,
        };
        defer heads.deinit();
        var values = heads.keys.valueIterator();
        while (values.next()) |value| if (!try blobPresent(io, root, value.*)) break :sound false;
        break :sound true;
    } else wm.heads.len == 0 and !(try fileExists(io, log, "heads.bin")) and !journal_present;
    if (sound) return;
    if (wm.heads.len != 0) {
        if (!journal_present) {
            try publish(link, io, log, "heads.bin.tmp", "heads.bin", wm.heads);
        } else {
            // Publish the barrier image under a generation above every journal and base
            // generation on disk, so a leftover journal is stale in one atomic step.
            var gen: u64 = 0;
            if (current) |c| if (c.len >= 16 and std.mem.eql(u8, c[0..8], hj.base_v3_magic)) {
                gen = @max(gen, std.mem.readInt(u64, c[8..16], .little));
            };
            if (journal) |j| {
                if (j.len >= 16) gen = @max(gen, std.mem.readInt(u64, j[8..16], .little));
            } else if (try journalHeaderGen(io, log)) |jg| {
                // Unreadable journal (oversize/short): its sealed header still names a
                // generation; fold it so a crash before the delete below can never
                // replay that journal over the restored image.
                gen = @max(gen, jg);
            }
            var image = rlog.decodeHeads(a, wm.heads) catch return error.Corrupt;
            defer image.deinit();
            gen = @max(gen, image.generation);
            if (gen == std.math.maxInt(u64)) return error.Corrupt;
            const bytes = try hj.encodeImage(a, &image.keys, gen + 1);
            defer a.free(bytes);
            try publish(link, io, log, "heads.bin.tmp", "heads.bin", bytes);
            try faultio.boundary(link, .roll_remove);
            _ = try deleteIfPresent(io, log, hj.journal_name);
            try faultio.syncDir(link, io, log, .roll_directory_sync);
        }
    } else {
        try faultio.boundary(link, .roll_remove);
        _ = try deleteIfPresent(io, log, hj.journal_name);
        _ = try deleteIfPresent(io, log, "heads.bin");
        try faultio.syncDir(link, io, log, .roll_directory_sync);
    }
    report.heads_restored = true;
}
/// Generation of a heads journal whose 48-byte header is intact, else null.
fn journalHeaderGen(io: Io, log: Io.Dir) !?u64 {
    const file = log.openFile(io, hj.journal_name, .{}) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer file.close(io);
    var header: [hj.header_bytes]u8 = undefined;
    if (try file.readPositionalAll(io, &header, 0) != header.len) return null;
    const gen = std.mem.readInt(u64, header[8..16], .little);
    if (!std.mem.eql(u8, &header, &hj.encodeHeader(gen))) return null;
    return gen;
}
fn fileExists(io: Io, dir: Io.Dir, name: []const u8) !bool {
    _ = dir.statFile(io, name, .{}) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    return true;
}

pub const Appended = struct { seq: u64, hash: Hash };

pub const TieredStore = struct {
    allocator: Allocator,
    io: Io,
    root: Io.Dir,
    options: Options,
    arena: Arena,
    log: ReceiptLog,
    watermark: Watermark,
    recovery: Recovery,
    dirty_blobs: std.AutoHashMapUnmanaged(Hash, void) = .empty,
    dirty_shards: std.StaticBitSet(256) = .initEmpty(),
    dirty_nodes: std.ArrayList([]u8) = .empty,
    poisoned: bool = false,
    fault: faultio.State = .{},

    /// Runs `recover()` first, then opens the arena and log with sync off.
    pub fn open(a: Allocator, io: Io, parent: Io.Dir, name: []const u8, options: Options) !TieredStore {
        try parent.createDirPath(io, name);
        const root = try parent.openDir(io, name, .{});
        errdefer root.close(io);
        const report = try recover(a, io, root, options);
        var arena = try Arena.open(a, io, root, "arena", .{ .sync = false, .max_blob_bytes = options.max_blob_bytes });
        errdefer arena.close();
        var log = try ReceiptLog.open(a, io, root, "log", .{ .sync = false, .segment_bytes = options.segment_bytes, .max_payload = options.max_payload });
        errdefer log.close();
        const wm = try readWatermark(a, io, root);
        return .{ .allocator = a, .io = io, .root = root, .options = options, .arena = arena, .log = log, .watermark = wm, .recovery = report };
    }

    /// Closes without a barrier: anything SOFT stays SOFT.
    pub fn close(self: *TieredStore) void {
        self.arena.close();
        self.log.close();
        self.watermark.deinit(self.allocator);
        self.dirty_blobs.deinit(self.allocator);
        for (self.dirty_nodes.items) |n| self.allocator.free(n);
        self.dirty_nodes.deinit(self.allocator);
        self.root.close(self.io);
    }

    /// Test only: one frozen fault hook for the store, its arena and its log.
    pub fn attachFaults(self: *TieredStore, comptime f: type, hook: *const f.FaultHook) void {
        if (!builtin.is_test) @compileError("test only");
        self.fault.attach(f, hook);
        self.arena.fault.attach(f, hook);
        self.log.fault.attach(f, hook);
    }

    fn link(self: *TieredStore) faultio.Link {
        return faultio.link(&self.fault);
    }
    fn guard(self: *TieredStore) !void {
        if (self.poisoned) return error.Poisoned;
    }

    /// SOFT landing of a blob.
    pub fn put(self: *TieredStore, bytes: []const u8) !Hash {
        try self.guard();
        errdefer self.poisoned = true;
        try self.dirty_blobs.ensureUnusedCapacity(self.allocator, 1);
        const hash = try self.arena.put(bytes);
        self.dirty_blobs.putAssumeCapacity(hash, {});
        self.dirty_shards.set(hash[2]);
        return hash;
    }

    /// SOFT landing of one receipt.
    pub fn append(self: *TieredStore, node: []const u8, kind: []const u8, at: []const u8, body: []const u8) !Appended {
        try self.guard();
        errdefer self.poisoned = true;
        try self.markNode(node);
        try faultio.boundary(self.link(), .frame_write);
        const r = try self.log.append(node, kind, at, body);
        defer rlog.freeReceipt(self.allocator, r);
        return .{ .seq = r.seq, .hash = r.hash };
    }

    /// Compare-and-swap of one head. The heads file itself is always synced
    /// by the log, but the object it names may still be SOFT.
    pub fn swap(self: *TieredStore, key: []const u8, expected: ?Hash, new: Hash) !rlog.CasResult {
        try self.guard();
        errdefer self.poisoned = true;
        return self.log.cas(key, expected, new);
    }

    pub fn getHead(self: *TieredStore, key: []const u8) !?Hash {
        try self.guard();
        return self.log.getKey(key);
    }
    pub fn get(self: *TieredStore, a: Allocator, hash: Hash) ![]u8 {
        try self.guard();
        return self.arena.get(a, hash, null);
    }
    pub fn read(self: *TieredStore, a: Allocator, node: []const u8, from: u64, limit: u64) ![]rlog.Receipt {
        try self.guard();
        return self.log.read(a, node, from, limit);
    }
    pub fn head(self: *TieredStore, node: []const u8) !u64 {
        try self.guard();
        return self.log.head(node);
    }
    /// The barrier number everything HARD is covered by.
    pub fn hardBarrier(self: *const TieredStore) u64 {
        return self.watermark.barrier;
    }

    fn markNode(self: *TieredStore, node: []const u8) !void {
        for (self.dirty_nodes.items) |n| if (std.mem.eql(u8, n, node)) return;
        rlog.validateNode(node) catch return error.InvalidNode;
        const owned = try self.allocator.dupe(u8, node);
        errdefer self.allocator.free(owned);
        try self.dirty_nodes.append(self.allocator, owned);
    }

    /// Turns every SOFT landing so far into a HARD landing and returns the
    /// new barrier number. Any failure poisons the handle: reopen (which
    /// recovers) before continuing.
    pub fn barrier(self: *TieredStore) !u64 {
        try self.guard();
        errdefer self.poisoned = true;
        const a = self.allocator;
        const io = self.io;
        const started = nowNs(io);
        // 1. Dirty blobs.
        var blobs = self.dirty_blobs.keyIterator();
        while (blobs.next()) |hash| {
            var path: [71]u8 = undefined;
            const hex = hexName(hash.*);
            path[0..2].* = hex[4..6].*;
            path[2] = '/';
            path[3..].* = hex;
            const file = try self.arena.dir.openFile(io, &path, .{});
            defer file.close(io);
            try faultio.sync(self.link(), io, file, .file_sync);
        }
        // 2. Shard directories, then the arena directory.
        var shards = self.dirty_shards.iterator(.{});
        while (shards.next()) |byte| {
            const name = std.fmt.bytesToHex([1]u8{@intCast(byte)}, .lower);
            const shard = try self.arena.dir.openDir(io, &name, .{});
            defer shard.close(io);
            try faultio.syncDir(self.link(), io, shard, .directory_sync);
        }
        try faultio.syncDir(self.link(), io, self.arena.dir, .directory_sync);
        // 3. Log segments from the previous HARD segment on, node dirs, log dir.
        var entries: std.ArrayList(Entry) = .empty;
        defer {
            for (entries.items) |e| a.free(e.node);
            entries.deinit(a);
        }
        for (self.dirty_nodes.items) |name| {
            const state = self.log.nodes.get(name) orelse continue;
            if (state.seq == 0) continue;
            const from: u32 = if (self.watermark.find(name)) |e| e.segment else 1;
            const node = try self.log.dir.openDir(io, name, .{});
            defer node.close(io);
            var s = from;
            while (s <= state.segment) : (s += 1) {
                var buf: [14]u8 = undefined;
                const file = try node.openFile(io, segmentName(&buf, s), .{});
                defer file.close(io);
                try faultio.sync(self.link(), io, file, .file_sync);
            }
            try faultio.syncDir(self.link(), io, node, .directory_sync);
            const owned = try a.dupe(u8, name);
            entries.append(a, .{ .node = owned, .segment = state.segment, .offset = state.size, .seq = state.seq, .hash = state.hash }) catch |err| {
                a.free(owned);
                return err;
            };
        }
        try faultio.syncDir(self.link(), io, self.log.dir, .directory_sync);
        // 4. Heads.
        const raw_heads = (try readSmall(a, io, self.log.dir, "heads.bin", max_heads_bytes)) orelse try a.alloc(u8, 0);
        defer a.free(raw_heads);
        // RS-02: with a heads journal the barrier keeps the materialised image.
        const journal = try readSmall(a, io, self.log.dir, hj.journal_name, hj.max_journal_bytes);
        defer if (journal) |j| a.free(j);
        const heads = if (journal != null and raw_heads.len != 0) image: {
            var state = try hj.materialize(a, raw_heads, journal);
            defer state.deinit();
            break :image try hj.encodeImage(a, &state.keys, state.base_generation);
        } else try a.dupe(u8, raw_heads);
        defer a.free(heads);
        if (heads.len != 0) {
            const file = try self.log.dir.openFile(io, "heads.bin", .{});
            defer file.close(io);
            try faultio.sync(self.link(), io, file, .metadata_sync);
            if (journal != null) {
                const jf = try self.log.dir.openFile(io, hj.journal_name, .{});
                defer jf.close(io);
                try faultio.sync(self.link(), io, jf, .metadata_sync);
            }
            try faultio.syncDir(self.link(), io, self.log.dir, .publication_sync);
        }
        try faultio.syncDir(self.link(), io, self.root, .directory_sync);
        // 5. Watermark: carried entries plus refreshed ones, sorted by node.
        for (self.watermark.entries) |old| {
            var refreshed = false;
            for (entries.items) |e| refreshed = refreshed or std.mem.eql(u8, e.node, old.node);
            if (refreshed) continue;
            const owned = try a.dupe(u8, old.node);
            entries.append(a, .{ .node = owned, .segment = old.segment, .offset = old.offset, .seq = old.seq, .hash = old.hash }) catch |err| {
                a.free(owned);
                return err;
            };
        }
        std.mem.sort(Entry, entries.items, {}, struct {
            fn less(_: void, x: Entry, y: Entry) bool {
                return std.mem.order(u8, x.node, y.node) == .lt;
            }
        }.less);
        var next: Watermark = .{ .barrier = self.watermark.barrier + 1, .started_ns = started, .entries = entries.items, .heads = heads };
        const bytes = try encodeWatermark(a, next);
        defer a.free(bytes);
        try publish(self.link(), io, self.root, watermark_temp, watermark_name, bytes);
        // Published: adopt it in memory.
        const owned_entries = try entries.toOwnedSlice(a);
        next.heads = a.dupe(u8, heads) catch |err| {
            for (owned_entries) |e| a.free(e.node);
            a.free(owned_entries);
            return err;
        };
        next.entries = owned_entries;
        std.crypto.hash.sha2.Sha256.hash(heads, &next.heads_digest, .{});
        self.watermark.deinit(a);
        self.watermark = next;
        self.dirty_blobs.clearRetainingCapacity();
        self.dirty_shards = .initEmpty();
        for (self.dirty_nodes.items) |n| a.free(n);
        self.dirty_nodes.clearRetainingCapacity();
        return self.watermark.barrier;
    }
};

test "isBlobName accepts valid lowercase hex name" {
    try std.testing.expect(isBlobName("1e20" ++ "0123456789abcdef" ** 4));
}

test "isBlobName rejects wrong prefix" {
    try std.testing.expect(!isBlobName("1e21" ++ "0123456789abcdef" ** 4));
    try std.testing.expect(!isBlobName("2e20" ++ "0123456789abcdef" ** 4));
}

test "isBlobName rejects uppercase" {
    try std.testing.expect(!isBlobName("1e20" ++ "0123456789ABCDEF" ** 4));
    try std.testing.expect(!isBlobName("1E20" ++ "0123456789abcdef" ** 4));
}

test "isBlobName rejects wrong length" {
    const valid = "1e20" ++ "0123456789abcdef" ** 4;
    try std.testing.expect(!isBlobName(valid[0..67]));
    try std.testing.expect(!isBlobName("1e20" ++ "0123456789abcdef" ** 4 ++ "a"));
}

test "isBlobName rejects non-hex body char" {
    var buf: [68]u8 = undefined;
    @memcpy(&buf, "1e20" ++ "0123456789abcdef" ** 4);
    buf[10] = 'g';
    try std.testing.expect(!isBlobName(&buf));
}
